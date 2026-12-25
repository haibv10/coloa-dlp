//! `coloa check`: does the running kernel have what Coloa needs?

use std::fs;
use std::process::ExitCode;

use anyhow::Result;
use libbpf_rs::btf::{Btf, types::Func};

const LSM_LIST: &str = "/sys/kernel/security/lsm";

/// Kernel functions Coloa depends on, and what each one is for.
const FUNCTIONS: [(&str, &str); 19] = [
    ("bpf_lsm_file_open", "LSM hook file_open"),
    (
        "bpf_lsm_ptrace_access_check",
        "LSM hook ptrace_access_check",
    ),
    ("bpf_lsm_mmap_file", "LSM hook mmap_file"),
    ("bpf_lsm_file_permission", "LSM hook file_permission"),
    ("bpf_lsm_socket_connect", "LSM hook socket_connect"),
    ("bpf_lsm_socket_sendmsg", "LSM hook socket_sendmsg"),
    ("bpf_lsm_task_alloc", "LSM hook task_alloc"),
    (
        "bpf_lsm_bprm_check_security",
        "LSM hook bprm_check_security",
    ),
    ("anon_pipe_read", "kernel function anon_pipe_read"),
    ("free_pipe_info", "kernel function free_pipe_info"),
    ("splice_file_to_pipe", "kernel function splice_file_to_pipe"),
    ("do_splice", "kernel function do_splice"),
    ("do_tee", "kernel function do_tee"),
    ("bpf_rcu_read_lock", "kfunc bpf_rcu_read_lock"),
    ("bpf_get_file_xattr", "kfunc bpf_get_file_xattr"),
    ("bpf_get_task_exe_file", "kfunc bpf_get_task_exe_file"),
    ("bpf_put_file", "kfunc bpf_put_file"),
    ("bpf_path_d_path", "kfunc bpf_path_d_path"),
    // The prefix itself is not visible from outside the kernel. This kfunc only
    // works on that prefix, and both first appeared in Linux 6.15.
    ("bpf_set_dentry_xattr", "xattr prefix security.bpf."),
];

pub fn run() -> Result<ExitCode> {
    let mut ok = true;
    let mut report = |name: &str, problem: Option<String>| match problem {
        None => println!("ok       {name}"),
        Some(problem) => {
            ok = false;
            println!("MISSING  {name}: {problem}");
        }
    };

    report(
        "BPF LSM enabled",
        match fs::read_to_string(LSM_LIST) {
            Ok(list) if has_bpf(&list) => None,
            Ok(list) => Some(format!(
                "active LSMs are \"{}\"; add bpf to the lsm= kernel parameter",
                list.trim()
            )),
            Err(error) => Some(format!("cannot read {LSM_LIST}: {error}")),
        },
    );

    match Btf::from_vmlinux() {
        Ok(btf) => {
            report("kernel BTF", None);
            for (function, name) in FUNCTIONS {
                let found = btf.type_by_name::<Func>(function).is_some();
                report(
                    name,
                    (!found).then(|| format!("the kernel has no {function}")),
                );
            }
        }
        Err(error) => report("kernel BTF", Some(error.to_string())),
    }

    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn has_bpf(lsm_list: &str) -> bool {
    lsm_list.trim().split(',').any(|lsm| lsm == "bpf")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bpf_must_be_a_whole_entry_of_the_lsm_list() {
        assert!(has_bpf("lockdown,capability,bpf,ima\n"));
        assert!(has_bpf("bpf"));
        assert!(!has_bpf("lockdown,capability,apparmor\n"));
        assert!(!has_bpf("capability,bpfilter\n"));
        assert!(!has_bpf(""));
    }
}
