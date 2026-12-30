{
  description = "Bash journal logging builtins";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs, ... }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      each = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in {
      packages = each (pkgs: {
        vmTest = import ./vm-test.nix {
          inherit pkgs;
          module = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        };
        default = pkgs.stdenv.mkDerivation {
          pname = "bash-journal-log";
          version = pkgs.lib.removeSuffix "\n" (builtins.readFile ./version.txt);
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [ ./Makefile ./log.c ./test.sh ./test_journal.py ./stress.py ];
          };
          checkTarget = "check stress";
          SHELL_HEADERS = "${pkgs.bashInteractive.dev}/include/bash";
          nativeBuildInputs = [ pkgs.bashInteractive pkgs.python3 ];
          doCheck = true;
          installFlags = [ "PREFIX=$(out)" ];
        };
      });
      checks = nixpkgs.lib.genAttrs systems (system: { inherit (self.packages.${system}) default; });
      devShells = each (pkgs: {
        default = pkgs.mkShell {
          packages = [ pkgs.bashInteractive pkgs.gnumake pkgs.python3 ];
          SHELL_HEADERS = "${pkgs.bashInteractive.dev}/include/bash";
        };
      });
    };
}
