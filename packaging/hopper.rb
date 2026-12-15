# Homebrew formula template for a tap (e.g. omerdikyol/homebrew-tap).
# Replace the placeholder url and sha256 for each release tag before publishing.
class Hopper < Formula
  desc "SOCKS5 and HTTP CONNECT proxy routing over pools of upstreams"
  homepage "https://github.com/omerdikyol/hopper"
  url "https://github.com/omerdikyol/hopper/archive/refs/tags/v0.0.0.tar.gz"
  sha256 "REPLACE_WITH_RELEASE_TARBALL_SHA256"
  license "MIT"

  depends_on "go" => :build

  def install
    ldflags = %W[
      -s -w
      -X main.version=#{version}
    ]
    system "go", "build", *std_go_args(ldflags: ldflags), "./cmd/hopper"
  end

  test do
    # `hopper -h` prints flag usage to stderr and exits with status 0.
    output = shell_output("#{bin}/hopper -h 2>&1", 0)
    assert_match "Usage of", output
    assert_match "-listen", output
    assert_match version.to_s, shell_output("#{bin}/hopper -version")
  end
end
