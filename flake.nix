{
  description = "Bash journal logging builtins";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs, ... }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      each = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in {
      devShells = each (pkgs: {
        default = pkgs.mkShell {
          packages = [ pkgs.bashInteractive pkgs.gnumake pkgs.python3 ];
          SHELL_HEADERS = "${pkgs.bashInteractive.dev}/include/bash";
        };
      });
    };
}
