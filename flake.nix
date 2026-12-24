{
  description = "Boresight v0.4.0: 100% local offensive-security intelligence engine powered by ASMIE v0.4.0";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";
  };

  outputs = { self, nixpkgs }:
    let
      version = "0.4.0";
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs:
        let
          python = pkgs.python312;
          pyPkgs = python.pkgs;
          sharedExt = if pkgs.stdenv.isDarwin then "dylib" else "so";
          simdFlags =
            if pkgs.stdenv.isDarwin then
              "-dynamiclib -fPIC" + (if pkgs.stdenv.isAarch64 then " -march=armv8.2-a+dotprod" else "")
            else
              "-shared -fPIC";

          boresightSimd = pkgs.stdenv.mkDerivation {
            pname = "boresight-simd";
            inherit version;
            src = ./backend/boresight/native;
            dontUnpack = true;
            buildPhase = ''
              $CC -O3 -std=c99 -fno-math-errno ${simdFlags} \
                -o libboresight_simd.${sharedExt} $src/boresight_simd.c -lm
            '';
            installPhase = ''
              mkdir -p $out/lib
              cp libboresight_simd.${sharedExt} $out/lib/
            '';
          };

          boresightPkg = pyPkgs.buildPythonApplication {
            pname = "boresight";
            inherit version;
            pyproject = true;
            src = ./.;

            nativeBuildInputs = [
              pyPkgs.setuptools
              pyPkgs.wheel
            ];

            propagatedBuildInputs = [
              pyPkgs.fastapi
              pyPkgs.uvicorn
              pyPkgs.pydantic
              pyPkgs.numpy
              pyPkgs.onnxruntime
              pyPkgs.tokenizers
              pyPkgs.pyyaml
              pyPkgs.defusedxml
            ];

            postInstall = ''
              mkdir -p $out/share/boresight/db
              cp db/schema.sql $out/share/boresight/db/schema.sql
              cp ${boresightSimd}/lib/libboresight_simd.${sharedExt} \
                 $out/${python.sitePackages}/boresight/native/libboresight_simd.${sharedExt}
            '';

            makeWrapperArgs = [
              "--set-default BORESIGHT_OFFLINE 1"
              "--set-default BORESIGHT_ROOT $out/share/boresight"
            ];

            doCheck = false;

            meta = with pkgs.lib; {
              description = "100% local offensive-security intelligence engine powered by ASMIE v0.4.0";
              homepage = "https://github.com/xonoxitron/boresight";
              license = licenses.mit;
              mainProgram = "boresight";
              platforms = platforms.unix;
            };
          };
        in
        {
          default = boresightPkg;
          boresight = boresightPkg;
          boresight-simd = boresightSimd;
        });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          name = "boresight-dev";
          packages = with pkgs; [
            python312
            python312Packages.pip
            python312Packages.virtualenv
            cmake
            ninja
            pkg-config
            nodejs_22
            sqlite
            jq
            shellcheck
            go
            rustc
            cargo
          ];
          shellHook = ''
            export BORESIGHT_OFFLINE=1
            echo "[boresight-dev] Nix shell ready (v${version}, BORESIGHT_OFFLINE=1)"
          '';
        };
      });

      checks = forAllSystems (pkgs: {
        repo-audit = pkgs.runCommand "boresight-repo-audit" {
          nativeBuildInputs = [ pkgs.python312 ];
        } ''
          cp -r ${self} src
          chmod -R u+w src
          cd src
          python3 scripts/check_repo.py --strict-security
          touch $out
        '';
      });
    };
}
