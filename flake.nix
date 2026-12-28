{
  description = "Boresight v0.7.0: 100% local offensive-security intelligence engine powered by ASMIE v0.5.0";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";
    asmie = {
      url = "github:xonoxitron/asmie/v0.5.0";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, asmie }:
    let
      version = "0.7.0";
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
              "-shared -fPIC -pthread" + (if pkgs.stdenv.isAarch64 then " -march=armv8.2-a+dotprod" else "");

          boresightAsmie = pkgs.stdenv.mkDerivation {
            pname = "boresight-asmie";
            inherit version;
            src = asmie;
            nativeBuildInputs = [
              pkgs.cmake
              pkgs.ninja
            ];
            cmakeFlags = [
              "-DCMAKE_BUILD_TYPE=Release"
              "-DASMIE_BUILD_SHARED=ON"
              "-DASMIE_BUILD_EXAMPLES=OFF"
              "-DASMIE_BUILD_TESTS=OFF"
              "-DASMIE_BUILD_BENCHES=OFF"
            ];
            installPhase = ''
              mkdir -p $out/lib $out/bin $out/share/boresight/asmie/bindings/python
              cp -P libasmie.${sharedExt}* $out/lib/
              if [ -f asmie-cli ]; then cp asmie-cli $out/bin/; fi
              cp $src/bindings/python/asmie.py $out/share/boresight/asmie/bindings/python/asmie.py
            '';
          };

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
              mkdir -p $out/share/boresight/db $out/share/boresight/docs/schemas $out/share/boresight/asmie/bindings/python
              cp db/schema.sql $out/share/boresight/db/schema.sql
              cp docs/schemas/*.json $out/share/boresight/docs/schemas/
              cp ${boresightAsmie}/share/boresight/asmie/bindings/python/asmie.py \
                 $out/share/boresight/asmie/bindings/python/asmie.py
              cp ${boresightSimd}/lib/libboresight_simd.${sharedExt} \
                 $out/${python.sitePackages}/boresight/native/libboresight_simd.${sharedExt}
              if [ -f frontend/dist/index.html ]; then
                mkdir -p $out/share/boresight/frontend/dist
                cp -r frontend/dist/. $out/share/boresight/frontend/dist/
              fi
            '';

            # Keep BORESIGHT_ROOT in read-only /nix/store while defaulting all
            # writable corpora, models, and state DB paths to XDG_STATE_HOME (no EROFS).
            makeWrapperArgs = [
              "--set-default BORESIGHT_OFFLINE 1"
              "--set-default BORESIGHT_ROOT $out/share/boresight"
              "--set-default BORESIGHT_ASMIE_LIB ${boresightAsmie}/lib/libasmie.${sharedExt}"
              "--set-default BORESIGHT_ASMIE_PY_DIR ${boresightAsmie}/share/boresight/asmie/bindings/python"
              "--set-default BORESIGHT_SIMD_LIB ${boresightSimd}/lib/libboresight_simd.${sharedExt}"
              ''--run 'export BORESIGHT_DATA_DIR="''${BORESIGHT_DATA_DIR:-''${XDG_STATE_HOME:-$HOME/.local/state}/boresight}"' ''
              ''--run 'export BORESIGHT_MODELS_DIR="''${BORESIGHT_MODELS_DIR:-$BORESIGHT_DATA_DIR/models}"' ''
              ''--run 'export BORESIGHT_DB="''${BORESIGHT_DB:-$BORESIGHT_DATA_DIR/boresight.db}"' ''
            ];

            doCheck = false;

            meta = with pkgs.lib; {
              description = "100% local offensive-security intelligence engine powered by ASMIE v0.5.0";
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
          boresight-asmie = boresightAsmie;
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
