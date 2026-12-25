//! Messages between the daemon and `coloa-worker`.
//!
//! They talk over a `SOCK_SEQPACKET` Unix socket, which the worker gets as its
//! standard input. The daemon first sends the rules as JSON. After that, each
//! request is one open file and each answer one [`Outcome`] as JSON.

use std::fs::File;
use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use anyhow::{Context, Result, ensure};
use coloa_common::config::Rule;
use rustix::io::retry_on_intr;
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketFlags, SocketType, recv, recvmsg, send, sendmsg,
    socketpair,
};

use crate::Outcome;

/// The kernel's default socket buffer does not allow larger messages.
const MAX_MESSAGE: usize = 200 * 1024;

pub fn socket_pair() -> Result<(OwnedFd, OwnedFd)> {
    Ok(socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

pub fn send_rules(socket: impl AsFd, rules: &[Rule]) -> Result<()> {
    let message = serde_json::to_vec(rules)?;
    ensure!(message.len() <= MAX_MESSAGE, "the rules are too large");
    send_all(socket.as_fd(), &message)
}

pub fn receive_rules(socket: impl AsFd) -> Result<Vec<Rule>> {
    let message = receive(socket.as_fd())?.context("the daemon closed the connection")?;
    Ok(serde_json::from_slice(&message)?)
}

pub fn send_file(socket: impl AsFd, file: &File) -> Result<()> {
    let fds = [file.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    control.push(SendAncillaryMessage::ScmRights(&fds));
    // A message needs at least one byte to carry a file.
    let data = [IoSlice::new(&[0])];
    retry_on_intr(|| sendmsg(&socket, &data, &mut control, SendFlags::NOSIGNAL))?;
    Ok(())
}

/// Returns `None` when the daemon has closed the connection.
pub fn receive_file(socket: impl AsFd) -> Result<Option<File>> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0];
    let received = retry_on_intr(|| {
        let mut data = [IoSliceMut::new(&mut byte)];
        recvmsg(&socket, &mut data, &mut control, RecvFlags::CMSG_CLOEXEC)
    })?;
    if received.bytes == 0 {
        return Ok(None);
    }
    let file = control.drain().find_map(|message| match message {
        RecvAncillaryMessage::ScmRights(mut fds) => fds.next(),
        _ => None,
    });
    Ok(Some(file.context("a request came without a file")?.into()))
}

pub fn send_outcome(socket: impl AsFd, outcome: &Outcome) -> Result<()> {
    send_all(socket.as_fd(), &serde_json::to_vec(outcome)?)
}

/// Returns `None` when the worker has exited.
pub fn receive_outcome(socket: impl AsFd) -> Result<Option<Outcome>> {
    match receive(socket.as_fd())? {
        Some(message) => Ok(Some(serde_json::from_slice(&message)?)),
        None => Ok(None),
    }
}

fn send_all(socket: BorrowedFd, message: &[u8]) -> Result<()> {
    retry_on_intr(|| send(socket, message, SendFlags::NOSIGNAL))?;
    Ok(())
}

fn receive(socket: BorrowedFd) -> Result<Option<Vec<u8>>> {
    let mut buffer = vec![0; MAX_MESSAGE + 1];
    let (len, _) = retry_on_intr(|| recv(socket, buffer.as_mut_slice(), RecvFlags::empty()))?;
    ensure!(len <= MAX_MESSAGE, "a message is too large");
    buffer.truncate(len);
    Ok((len > 0).then_some(buffer))
}
