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

        ndkHostTag = if pkgs.stdenv.isDarwin then "darwin-x86_64" else "linux-x86_64";
        # API 21 matches cargo-ndk's default and Termux's minimum.
        ndkClang = "${androidComposition.androidsdk}/libexec/android-sdk/ndk-bundle/toolchains/llvm/prebuilt/${ndkHostTag}/bin/aarch64-linux-android21-clang";
      in
      {
        # nix build → ./result/bin/ssh-android-agent (aarch64-linux-android)
        packages.default = pkgs.stdenv.mkDerivation {
          pname = "ssh-android-agent";
          version = "0.1.0";
          src = self;

          nativeBuildInputs = [
            rustToolchain
            pkgs.rustPlatform.cargoSetupHook
          ];
          cargoDeps = pkgs.rustPlatform.importCargoLock { lockFile = ./Cargo.lock; };

          buildPhase = ''
            export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=${ndkClang}
            cargo build --release --frozen --target aarch64-linux-android
          '';

          installPhase = ''
            install -Dm755 target/aarch64-linux-android/release/ssh-android-agent \
              $out/bin/ssh-android-agent
          '';

          meta.description = "ssh-agent backed by the Android hardware Keystore (aarch64-linux-android binary)";
        };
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
