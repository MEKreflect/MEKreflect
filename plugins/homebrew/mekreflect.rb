# Pre-publication Homebrew formula template for MEKreflect (Section 9.5 & P1-07).
# Status: UNPUBLISHED TEMPLATE. Per Section 9.5, no invented release tag URL,
# version digest, or archive checksum is committed here. Populate `url` and
# `sha256` ONLY after an immutable public source release artifact is published
# and its SHA-256 digest has been independently verified.
class Mekreflect < Formula
  desc "Local open-source workbench for agent policy decisions, evidence, and Passports"
  homepage "https://github.com/MEKreflect/MEKreflect"
  license "Apache-2.0"

  # Populate from the independently verified immutable public release tag before tap publication:
  # url "<IMMUTABLE_PUBLIC_RELEASE_TARBALL_URL>"
  # sha256 "<INDEPENDENTLY_VERIFIED_ARCHIVE_SHA256>"

  depends_on "python@3.12"

  def install
    libexec.install "harness", "pipelines", "studio", "plugins", "LICENSE"
    libexec.install "mekreflect"
    chmod 0755, libexec/"mekreflect"

    (bin/"mekreflect").write <<~SH
      #!/usr/bin/env sh
      set -eu
      export PYTHONDONTWRITEBYTECODE=1
      export MEKREFLECT_PYTHON="#{Formula["python@3.12"].opt_bin}/python3.12"
      exec "#{libexec}/mekreflect" "$@"
    SH
    chmod 0755, bin/"mekreflect"
  end

  test do
    state = testpath/"mekreflect-state"
    doc_out = shell_output("#{bin}/mekreflect doctor --mode portable --state-dir #{state} --json")
    assert_match "\"portable_ready\":true", doc_out
    demo_out = shell_output("#{bin}/mekreflect demo --mode portable --headless --state-dir #{state} --json")
    assert_match "\"status\":\"OK\"", demo_out
    assert_match "\"tamper_passed\":true", demo_out
    run_id = demo_out[/"run_id":"([0-9a-f]{32})"/, 1]
    pass_out = testpath/"passport.html"
    shell_output("#{bin}/mekreflect passport --run-id #{run_id} --format html --output #{pass_out} --state-dir #{state} --json")
    ver_out = shell_output("#{bin}/mekreflect verify --passport #{pass_out} --state-dir #{state} --json")
    assert_match "\"verified\":true", ver_out
  end
end
