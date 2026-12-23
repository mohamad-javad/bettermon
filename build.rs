use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=bpf/bettermon.bpf.c");
    println!("cargo:rerun-if-changed=bpf/bettermon_shared.h");
    println!("cargo:rerun-if-changed=build.rs");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let bpf_out = out_dir.join("bettermon.bpf.o");

    let arch_define = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "-D__TARGET_ARCH_x86",
        Ok("aarch64") => "-D__TARGET_ARCH_arm64",
        Ok("riscv64") => "-D__TARGET_ARCH_riscv",
        Ok("powerpc64") => "-D__TARGET_ARCH_powerpc",
        Ok("s390x") => "-D__TARGET_ARCH_s390",
        _ => "-D__TARGET_ARCH_x86",
    };

    let clang = env::var("CLANG").unwrap_or_else(|_| {
        if std::path::Path::new("/usr/bin/clang").exists() {
            "/usr/bin/clang".to_string()
        } else {
            "clang".to_string()
        }
    });
    let mut clang_args: Vec<String> = vec![
        "-target".into(),
        "bpf".into(),
        "-O2".into(),
        "-g".into(),
        "-Wall".into(),
        "-Wextra".into(),
        "-Wno-unused-value".into(),
        "-Wno-pointer-sign".into(),
        "-Wno-compare-distinct-pointer-types".into(),
        "-Wno-unused-parameter".into(),
        arch_define.into(),
        "-I".into(),
        "bpf".into(),
    ];

    let multiarch_include = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => Some("/usr/include/x86_64-linux-gnu"),
        Ok("aarch64") => Some("/usr/include/aarch64-linux-gnu"),
        Ok("riscv64") => Some("/usr/include/riscv64-linux-gnu"),
        Ok("powerpc64") => Some("/usr/include/powerpc64le-linux-gnu"),
        Ok("s390x") => Some("/usr/include/s390x-linux-gnu"),
        _ => None,
    };
    if let Some(dir) = multiarch_include {
        if std::path::Path::new(dir).is_dir() {
            clang_args.push("-I".into());
            clang_args.push(dir.into());
        }
    }

    if let Ok(pkg_cflags) = Command::new("pkg-config")
        .args(["--cflags-only-I", "libbpf"])
        .output()
    {
        if pkg_cflags.status.success() {
            for flag in String::from_utf8_lossy(&pkg_cflags.stdout).split_whitespace() {
                if flag.starts_with("-I") {
                    clang_args.push(flag.into());
                }
            }
        }
    }

    clang_args.push("-c".into());
    clang_args.push("bpf/bettermon.bpf.c".into());
    clang_args.push("-o".into());

    let output = Command::new(&clang)
        .args(&clang_args)
        .arg(&bpf_out)
        .output()
        .unwrap_or_else(|e| panic!("failed to invoke {clang}: {e}"));

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        panic!(
            "clang failed to compile bpf/bettermon.bpf.c (status: {})\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        );
    }

    if let Ok(pkg_out) = Command::new("pkg-config")
        .args(["--libs-only-L", "libbpf"])
        .output()
    {
        if pkg_out.status.success() {
            for flag in String::from_utf8_lossy(&pkg_out.stdout).split_whitespace() {
                if let Some(dir) = flag.strip_prefix("-L") {
                    println!("cargo:rustc-link-search=native={dir}");
                }
            }
        }
    }

    println!("cargo:rustc-link-lib=bpf");
}
