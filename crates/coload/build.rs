//! Compiles the eBPF programs and generates the code that loads them.

use std::env;
use std::path::PathBuf;

use libbpf_cargo::SkeletonBuilder;

const SOURCE: &str = "../../bpf/coloa.bpf.c";

fn main() {
    println!("cargo:rerun-if-changed={SOURCE}");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("coloa.skel.rs");
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    SkeletonBuilder::new()
        .source(SOURCE)
        .clang_args([
            "-Wall",
            "-Werror",
            // Debian and Ubuntu keep <asm/types.h> here.
            "-idirafter",
            &format!("/usr/include/{arch}-linux-gnu"),
        ])
        .build_and_generate(out)
        .expect("cannot compile bpf/coloa.bpf.c; is clang installed?");
}
