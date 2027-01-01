{
  pkgs,
  lib,
  config,
  inputs,
  ...
}:

let
  # docs.rs documents on nightly with `--cfg docsrs`, which the crate turns into
  # `#![feature(doc_cfg)]`, and with every feature on both targets (see
  # `[package.metadata.docs.rs]`), a combination that compiles nowhere else.
  # Kept off PATH so stable stays the toolchain; `just docsrs-*` runs it through
  # `CARGO_NIGHTLY`. `nightly.latest` is whatever the rust-overlay input pins.
  rustNightly =
    let
      rustBin = inputs.rust-overlay.lib.mkRustBin { } pkgs.buildPackages;
    in
    rustBin.nightly.latest.minimal.override { targets = [ "wasm32-unknown-unknown" ]; };

  # cargo finds rustc and rustdoc on PATH rather than next to itself, so running
  # the nightly cargo by path alone would document with the stable rustdoc.
  cargoNightly = pkgs.writeShellScriptBin "cargo-nightly" ''
    export PATH="${rustNightly}/bin:$PATH"
    exec cargo "$@"
  '';

  # wasm-bindgen-test-runner finds geckodriver itself, but geckodriver looks for
  # Firefox in /Applications on macOS and on PATH on Linux. Point both at the Nix
  # ones, so the browser tests run the same Firefox everywhere.
  webdriverJson = pkgs.writeText "webdriver.json" (
    builtins.toJSON {
      "moz:firefoxOptions".binary = config.browsers.firefox.executable;
    }
  );
in
{
  cachix.pull = [ "sagikazarmark-dev" "sagikazarmark-ci" ];

  env = {
    CC_wasm32_unknown_unknown = "${pkgs.llvmPackages.clang-unwrapped}/bin/clang";

    # The docs.rs reproduction (`just docsrs`).
    CARGO_NIGHTLY = lib.getExe cargoNightly;

    GECKODRIVER = lib.getExe' config.browsers.firefox.driver.package "geckodriver";
    WASM_BINDGEN_TEST_WEBDRIVER_JSON = toString webdriverJson;
    # Also the budget for the browser to start, which defaults to a minute; a
    # cold CI runner has exceeded that.
    WASM_BINDGEN_TEST_TIMEOUT = "120";
  };

  packages = with pkgs; [
    just
    actionlint

    cargo-audit
    cargo-deny
    cargo-hack
    cargo-release
    cargo-watch
    cargo-expand
  ];

  # Firefox and geckodriver for the headless browser tests (tests/web_crypto.rs).
  browsers.firefox.enable = true;

  # Resolve worker-build and wasm-bindgen-cli from Cargo.lock.
  worker-build.enable = true;

  languages.rust = {
    enable = true;
    channel = "stable";
    lld.enable = true;

    wasm = {
      enable = true;
      wasm-bindgen-test-runner.enable = true;
      wasm-pack.enable = true;
    };
  };
}
