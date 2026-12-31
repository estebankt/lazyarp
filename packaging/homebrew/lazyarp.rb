class Lazyarp < Formula
  desc "ARP-based network scanner with a terminal UI"
  homepage "https://github.com/estebankt/lazyarp"
  version "0.2.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/estebankt/lazyarp/releases/download/v#{version}/lazyarp-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "8f7d7f571c480a6f744be47b1dc8a48d040bba904de3874f7bc6b3e0cb6e32ea"
    else
      url "https://github.com/estebankt/lazyarp/releases/download/v#{version}/lazyarp-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "ba706195bafe7bec716d122e63e307bd59285ade1de798e02be1e1e2342c9846"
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
