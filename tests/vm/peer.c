/* Sends a file over the network in many ways, and receives it.
 *
 * Usage: peer receive ADDRESS FILE   adds everything that arrives to FILE
 *        peer fetch ADDRESS FILE     reads from "peer serve"
 *        peer MODE ADDRESS FILE      sends FILE; see main() for the modes */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/vm_sockets.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <unistd.h>

static char buffer[4096];
static ssize_t len;
static struct sockaddr_storage address;
static socklen_t address_len;

static void check(int ok, const char *what)
{
	if (!ok) {
		perror(what);
		exit(1);
	}
}

static void parse(const char *text, int port)
{
	struct sockaddr_in6 *v6 = (void *)&address;
	struct sockaddr_in *v4 = (void *)&address;

	memset(&address, 0, sizeof(address));
	if (strchr(text, ':')) {
		v6->sin6_family = AF_INET6;
		v6->sin6_port = htons(port);
		check(inet_pton(AF_INET6, text, &v6->sin6_addr) == 1, text);
		address_len = sizeof(*v6);
	} else {
		v4->sin_family = AF_INET;
		v4->sin_port = htons(port);
		check(inet_pton(AF_INET, text, &v4->sin_addr) == 1, text);
		address_len = sizeof(*v4);
	}
}

static int new_socket(int type)
{
	int one = 1, fd = socket(address.ss_family, type, 0);

	check(fd >= 0, "socket");
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	return fd;
}

static int connected(int type)
{
	int fd = new_socket(type);

	check(!connect(fd, (void *)&address, address_len), "connect");
	return fd;
}

static int listening(void)
{
	int fd = new_socket(SOCK_STREAM);

	check(!bind(fd, (void *)&address, address_len) && !listen(fd, 16), "listen");
	return fd;
}

static void read_file(const char *path)
{
	int fd = open(path, O_RDONLY);

	check(fd >= 0, path);
	len = read(fd, buffer, sizeof(buffer));
	check(len > 0, path);
	close(fd);
}

static void send_to(int fd, int flags)
{
	check(sendto(fd, buffer, len, flags, (void *)&address, address_len) == len, "send");
}

static void copy(int from, int to)
{
	while ((len = read(from, buffer, sizeof(buffer))) > 0)
		check(write(to, buffer, len) == len, "write");
}

static void receive(const char *path)
{
	struct pollfd fds[2] = { { .events = POLLIN }, { .events = POLLIN } };
	int fd, file = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);

	check(file >= 0, path);
	fds[0].fd = listening();
	fds[1].fd = new_socket(SOCK_DGRAM);
	check(!bind(fds[1].fd, (void *)&address, address_len), "bind");
	for (;;) {
		poll(fds, 2, -1);
		if (fds[0].revents) {
			fd = accept(fds[0].fd, NULL, NULL);
			copy(fd, file);
			close(fd);
		}
		if (fds[1].revents) {
			len = read(fds[1].fd, buffer, sizeof(buffer));
			check(write(file, buffer, len) == len, "write");
		}
	}
}

int main(int argc, char **argv)
{
	struct sockaddr_vm vm = { .svm_family = AF_VSOCK, .svm_cid = 2, .svm_port = 7000 };
	struct sockaddr_storage target;
	const char *mode, *file;
	int fd, source, pipes[2];

	if (argc != 4)
		return 2;
	mode = argv[1];
	file = argv[3];
	parse(argv[2], strcmp(mode, "serve") && strcmp(mode, "fetch") ? 7000 : 7001);

	if (!strcmp(mode, "receive")) {
		receive(file);
	} else if (!strcmp(mode, "fetch")) {
		copy(connected(SOCK_STREAM), open(file, O_WRONLY | O_CREAT, 0644));
	} else if (!strcmp(mode, "tcp")) {
		read_file(file);
		check(write(connected(SOCK_STREAM), buffer, len) == len, "write");
	} else if (!strcmp(mode, "tcp-early")) { /* Connected before reading. */
		fd = connected(SOCK_STREAM);
		read_file(file);
		check(write(fd, buffer, len) == len, "write");
	} else if (!strcmp(mode, "tcp-decoy")) { /* Names an address that is ignored. */
		fd = connected(SOCK_STREAM);
		read_file(file);
		parse("127.0.0.1", 7000);
		send_to(fd, 0);
	} else if (!strcmp(mode, "tcp-fastopen")) { /* Connects while sending. */
		fd = new_socket(SOCK_STREAM);
		read_file(file);
		send_to(fd, MSG_FASTOPEN);
	} else if (!strcmp(mode, "sendfile")) {
		fd = connected(SOCK_STREAM);
		source = open(file, O_RDONLY);
		check(source >= 0, file);
		check(sendfile(fd, source, NULL, sizeof(buffer)) > 0, "sendfile");
	} else if (!strcmp(mode, "splice")) {
		fd = connected(SOCK_STREAM);
		source = open(file, O_RDONLY);
		check(source >= 0 && !pipe(pipes), file);
		len = splice(source, NULL, pipes[1], NULL, sizeof(buffer), 0);
		check(len > 0, "splice from file");
		check(splice(pipes[0], NULL, fd, NULL, len, 0) == len, "splice to socket");
	} else if (!strcmp(mode, "serve")) { /* The other side connects. */
		fd = accept(listening(), NULL, NULL);
		read_file(file);
		check(write(fd, buffer, len) == len, "write");
	} else if (!strcmp(mode, "udp")) {
		read_file(file);
		send_to(new_socket(SOCK_DGRAM), 0);
	} else if (!strcmp(mode, "udp-early")) {
		fd = connected(SOCK_DGRAM);
		read_file(file);
		check(write(fd, buffer, len) == len, "write");
	} else if (!strcmp(mode, "udp-redirect")) { /* Connected to somewhere else. */
		target = address;
		parse(address.ss_family == AF_INET ? "127.0.0.1" : "::1", 7000);
		fd = connected(SOCK_DGRAM);
		address = target;
		read_file(file);
		send_to(fd, 0);
	} else if (!strcmp(mode, "udp-unspec")) { /* IPv4 only. */
		fd = new_socket(SOCK_DGRAM);
		read_file(file);
		address.ss_family = AF_UNSPEC;
		send_to(fd, 0);
	} else if (!strcmp(mode, "vsock")) { /* To the host of the virtual machine. */
		fd = socket(AF_VSOCK, SOCK_STREAM, 0);
		check(fd >= 0, "socket");
		read_file(file);
		check(!connect(fd, (void *)&vm, sizeof(vm)), "connect");
	} else {
		return 2;
	}
	return 0;
}
