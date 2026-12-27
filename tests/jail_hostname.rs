//! The sandbox has one host name, whichever way a program asks for it.
#![cfg(target_os = "linux")]

mod common;

use common::{assert_ok, run_in};

#[test]
fn every_source_of_the_host_name_agrees() {
    require_bwrap!();
    if !std::path::Path::new("/etc/hostname")
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.is_file())
    {
        eprintln!("SKIPPED: this host has no regular /etc/hostname file");
        return;
    }
    let out = run_in(
        None,
        &["--no-network"],
        "cat /proc/sys/kernel/hostname /etc/hostname",
    );
    assert_eq!(assert_ok(&out), "ai-sandbox\nai-sandbox\n");
}
