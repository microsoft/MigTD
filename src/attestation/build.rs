// Copyright (c) 2022 Intel Corporation
//
// SPDX-License-Identifier: BSD-2-Clause-Patent

use std::env;
use std::path::Path;
use std::process::Command;

fn run_preparation_script(lib_path: &Path, script: &str, args: &[&str]) {
    let status = Command::new("bash")
        .arg(script)
        .args(args)
        .current_dir(lib_path)
        .status()
        .unwrap_or_else(|error| panic!("failed to run {script}: {error}"));
    assert!(status.success(), "{script} failed: {status}");
}

fn prepare_attestation_sources(lib_path: &Path) {
    if lib_path.join(".git").exists() {
        let status = Command::new("make")
            .arg("-C")
            .arg(lib_path)
            .arg("servtd_attest_preparation")
            .status()
            .expect("failed to run make servtd_attest_preparation for attestation library!");
        assert!(
            status.success(),
            "failed to build servtd_attest_preparation: {status}"
        );
        return;
    }

    // Source exports already contain the pinned SDK dependencies. Its offline
    // target applies the same preparation without fetching Git submodules.
    let status = Command::new("make")
        .arg("-C")
        .arg(lib_path.join("sdk"))
        .args(["servtd_attest_preparation", "OFFLINE_BUILD=1"])
        .status()
        .expect("failed to prepare attestation SDK source export");
    assert!(
        status.success(),
        "failed to prepare attestation SDK: {status}"
    );
    run_preparation_script(
        lib_path,
        "external/dcap_source/QuoteVerification/prepare_sgxssl.sh",
        &["nobuild"],
    );
}

fn main() {
    // Skip the compilation of attestation library when the remote attestation is not enabled or
    // running unit test.
    if cfg!(feature = "test") {
        return;
    }

    // Always use release build of attestation library.
    // Cargo will set the "DEBUG" variable to "false" if the profile is release, but it will
    // affect the behavior of the make of attestation lib. Remove the "DEBUG" variable if its
    // value is "false".
    let _ = env::var("DEBUG").ok().map(|_| env::remove_var("DEBUG"));

    // Unset the CC and AR variable
    let _ = env::var("CC").ok().map(|_| env::remove_var("CC"));
    let _ = env::var("AR").ok().map(|_| env::remove_var("AR"));

    let crate_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let lib_path = crate_path.join("../../deps/linux-sgx");

    prepare_attestation_sources(&lib_path);

    // make servtd_attest
    let status = Command::new("make")
        .arg("-C")
        .arg(&lib_path)
        .arg("servtd_attest")
        .status()
        .expect("failed to run make servtd_attest for attestation library!");
    assert!(status.success(), "failed to build servtd_attest: {status}");

    let search_dir = format!(
        "{}/external/dcap_source/QuoteGeneration/quote_wrapper/servtd_attest/linux",
        lib_path.display()
    );

    println!("cargo:rustc-link-search=native={search_dir}");

    // Use different linking approach based on feature
    #[cfg(feature = "AzCVMEmu")]
    {
        // Run the fixup script to create the modified library for AzCVMEmu
        let script_path = crate_path.join("fixup-libservtd-attest-lib.sh");
        let status = Command::new("bash")
            .arg(&script_path)
            .current_dir(&crate_path)
            .status()
            .expect("failed to run fixup-libservtd-attest-lib.sh script!");
        assert!(status.success(), "failed to run fixup script: {status}");
        println!("cargo:rustc-link-arg=-lservtd_attest_app");
        println!("cargo:rustc-link-arg=-lcrypto");
    }
    #[cfg(not(feature = "AzCVMEmu"))]
    println!("cargo:rustc-link-lib=static=servtd_attest");
}
