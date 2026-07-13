{
  description = "Minimal ssh-agent for Termux backed by the Android hardware Keystore";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
      flake-utils,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
          config = {
            allowUnfree = true;
            android_sdk.accept_license = true;
          };
        };

        rustToolchain = pkgs.rust-bin.stable.latest.default.override {
          extensions = [
            "rust-src"
            "rust-analyzer"
            "clippy"
          ];
          targets = [ "aarch64-linux-android" ];
        };

        androidComposition = pkgs.androidenv.composeAndroidPackages {
          includeNDK = true;
        };
      in
      {
        # Host development: protocol logic, unit tests, clippy.
        devShells.default = pkgs.mkShell {
          packages = [
            rustToolchain
            pkgs.nixfmt
          ];
        };

        # Cross-compiling the final binary for Termux (aarch64-linux-android).
        # Usage: nix develop .#android -c cargo ndk -t arm64-v8a build --release
        devShells.android = pkgs.mkShell {
          packages = [
            rustToolchain
            pkgs.cargo-ndk
          ];
          ANDROID_NDK_HOME = "${androidComposition.androidsdk}/libexec/android-sdk/ndk-bundle";
        };
      }
    );
}
