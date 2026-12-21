//! Release installer and workflow smoke checks (M8.4, NFR-OPS-2).

use std::path::PathBuf;

#[test]
fn install_script_points_at_github_releases() {
    let install = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("examples")
        .join("install.sh");
    let text = std::fs::read_to_string(&install).expect("read install.sh");
    assert!(
        text.contains("github.com/${REPO}/releases"),
        "install.sh must download from GitHub releases"
    );
    assert!(
        text.contains("aayushhzz/mcproxy"),
        "default MCPROXY_REPO must match origin remote"
    );
    assert!(
        text.contains("mcproxy-${os}-${arch}"),
        "install.sh must name artifacts by os and arch"
    );
}

#[test]
fn release_workflow_lists_linux_arm64() {
    let workflow = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(".github")
        .join("workflows")
        .join("release.yml");
    let text = std::fs::read_to_string(&workflow).expect("read release.yml");
    assert!(
        text.contains("build-linux-arm64") || text.contains("ubuntu-24.04-arm"),
        "release workflow should build linux arm64"
    );
    assert!(
        text.contains("mcproxy-linux-aarch64.tar.gz"),
        "release workflow should publish linux aarch64 tarball"
    );
}
