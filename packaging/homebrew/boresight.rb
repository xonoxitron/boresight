class Boresight < Formula
  include Language::Python::Virtualenv

  desc "100% local offensive-security intelligence engine powered by ASMIE v0.4.0"
  homepage "https://github.com/xonoxitron/boresight"
  # Tracks the annotated v0.6.0 release tag. When publishing to xonoxitron/homebrew-tap,
  # add `revision: "<git rev-parse v0.6.0^{commit}>"` and generate pinned `resource`
  # stanzas (`poet boresight`) for air-gapped bottle builds (`virtualenv_install_with_resources`).
  url "https://github.com/xonoxitron/boresight.git",
      tag: "v0.6.0"
  version "0.6.0"
  license "MIT"
  head "https://github.com/xonoxitron/boresight.git", branch: "main"

  depends_on "cmake" => :build
  depends_on "ninja" => :build
  depends_on "python@3.12"

  def install
    # 1. Build ASMIE v0.4.0 native shared library (.dylib on macOS, .so on Linux) & CLI
    if (buildpath/"asmie/CMakeLists.txt").exist?
      system "cmake", "-S", "asmie", "-B", "asmie/build", "-G", "Ninja",
             "-DCMAKE_BUILD_TYPE=Release",
             "-DASMIE_BUILD_SHARED=ON",
             "-DASMIE_BUILD_EXAMPLES=OFF",
             "-DASMIE_BUILD_TESTS=OFF",
             "-DASMIE_BUILD_BENCHES=OFF"
      system "cmake", "--build", "asmie/build", "--config", "Release", "--parallel"
      lib.install Dir["asmie/build/libasmie.*"]
      bin.install "asmie/build/asmie-cli" if (buildpath/"asmie/build/asmie-cli").exist?
    end

    # 2. Build portable C99 Int8 SIMD search kernel (runtime NEON/AVX2 dispatch)
    simd_src = buildpath/"backend/boresight/native/boresight_simd.c"
    simd_lib_name = OS.mac? ? "libboresight_simd.dylib" : "libboresight_simd.so"
    if simd_src.exist?
      flags = OS.mac? ? ["-dynamiclib", "-fPIC"] : ["-shared", "-fPIC", "-pthread"]
      flags << "-march=armv8.2-a+dotprod" if Hardware::CPU.arm?
      simd_out = buildpath/"backend/boresight/native/#{simd_lib_name}"
      system ENV.cc, "-O3", "-std=c99", "-fno-math-errno", *flags,
             "-o", simd_out, simd_src, "-lm"
      lib.install simd_out
    end

    # 3. Install canonical SQLite schema, ecosystem JSON schemas, ASMIE Python bindings & prebuilt offline SPA into pkgshare
    (pkgshare/"db").install "db/schema.sql"
    if (buildpath/"docs/schemas").directory?
      (pkgshare/"docs/schemas").install Dir["docs/schemas/*.json"]
    end
    if (buildpath/"asmie/bindings/python/asmie.py").exist?
      (pkgshare/"asmie/bindings/python").install "asmie/bindings/python/asmie.py"
    end
    if (buildpath/"frontend/dist/index.html").exist?
      (pkgshare/"frontend/dist").install Dir["frontend/dist/*"]
    end

    # 4. Install Boresight Python package into an isolated Homebrew virtualenv
    venv = virtualenv_create(libexec, "python3.12")
    venv.pip_install buildpath

    # 5. Emit offline-by-default CLI wrapper storing mutable data/models in XDG data dir
    #    (never inside the version-ephemeral Homebrew Cellar).
    asmie_lib_name = OS.mac? ? "libasmie.dylib" : "libasmie.so"
    (bin/"boresight").write_env_script(
      libexec/"bin/boresight",
      BORESIGHT_OFFLINE:      "${BORESIGHT_OFFLINE:-1}",
      BORESIGHT_ROOT:         pkgshare.to_s,
      BORESIGHT_DATA_DIR:     "${BORESIGHT_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/boresight}",
      BORESIGHT_MODELS_DIR:   "${BORESIGHT_MODELS_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/boresight/models}",
      BORESIGHT_DB:           "${BORESIGHT_DB:-${XDG_DATA_HOME:-$HOME/.local/share}/boresight/boresight.db}",
      BORESIGHT_ASMIE_LIB:    (lib/asmie_lib_name).to_s,
      BORESIGHT_ASMIE_PY_DIR: (pkgshare/"asmie/bindings/python").to_s,
      BORESIGHT_SIMD_LIB:     (lib/simd_lib_name).to_s,
    )
  end

  def caveats
    <<~EOS
      Boresight runs 100% offline by default (BORESIGHT_OFFLINE=1).
      Mutable corpora, models, and state default to:
        ${XDG_DATA_HOME:-$HOME/.local/share}/boresight
      Bootstrap local models and verify the installation:
        boresight init --embedder-only
        boresight doctor --fast --embedder-only
      Or pull the full ASMIE v0.4.0 local LLM profile:
        boresight init
    EOS
  end

  test do
    assert_match "0.6.0", shell_output("#{bin}/boresight --version")
    output = shell_output("BORESIGHT_OFFLINE=1 #{bin}/boresight models list --json")
    assert_match "all-MiniLM-L6-v2", output
  end
end
