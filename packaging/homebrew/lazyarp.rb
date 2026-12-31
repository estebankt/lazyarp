class Lazyarp < Formula
  desc "ARP-based network scanner with a terminal UI"
  homepage "https://github.com/estebankt/lazyarp"
  version "0.2.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/estebankt/lazyarp/releases/download/v#{version}/lazyarp-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "FILL_IN_AFTER_RELEASE"
    else
      url "https://github.com/estebankt/lazyarp/releases/download/v#{version}/lazyarp-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "FILL_IN_AFTER_RELEASE"
    end
  end

  def install
    bin.install "lazyarp"
  end

  def caveats
    <<~EOS
      lazyarp works without privileges. As root it sends ARP requests itself,
      which is faster on large networks:
        sudo lazyarp
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/lazyarp --version")
  end
end
