# frozen_string_literal: true

# The Homebrew tap of Silver Messenger lives in its repository:
#   brew tap iamforeveralonetoo/silver https://github.com/IAmForeverAloneToo/Silver-Messenger
#   brew trust iamforeveralonetoo/silver
#   brew install silver-messenger
# It installs the release archives by checksum. packaging/update.sh writes
# this file for a release; edit it there.
class SilverMessenger < Formula
  desc "End-to-end encrypted messaging in your terminal: the client and the relay"
  homepage "https://github.com/IAmForeverAloneToo/Silver-Messenger"
  license "AGPL-3.0-only"

  # A release carries the two programs as two files, so the client is the
  # download and the relay is a resource beside it.
  on_macos do
    on_arm do
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.1.0/silver-v1.1.0-aarch64-apple-darwin"
      sha256 "28b17b3789e8e8e8884e3ad9c3a1bc22b72eeff201c6bccfe90326a0d287a262"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.1.0/silver-relay-v1.1.0-aarch64-apple-darwin"
        sha256 "b66199e9f890ba8ce7f9666227596d0735681420c8e5b3acafadee1bdaec6917"
      end
    end
    on_intel do
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.1.0/silver-v1.1.0-x86_64-apple-darwin"
      sha256 "f1f739f6f45c7f8940b61ab015895990b80dccee5d341d74c79e1dfd847996d6"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.1.0/silver-relay-v1.1.0-x86_64-apple-darwin"
        sha256 "916299cac81a5722d7bc09e231cf7440541c2494746c819ede40f451ea2b977f"
      end
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.1.0/silver-v1.1.0-aarch64-unknown-linux-musl"
      sha256 "141742e7593420974cd6c97cf9ad8bf2fadc1d6b625dddabac8335b0f5d3fc34"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.1.0/silver-relay-v1.1.0-aarch64-unknown-linux-musl"
        sha256 "24dfc75a02b9204dd0523607b42b18e1d977d548644430f8b1d788b7192982b5"
      end
    end
    on_intel do
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.1.0/silver-v1.1.0-x86_64-unknown-linux-musl"
      sha256 "460b77dfeae2a36825d60f42a31a102ce083ac68fdf3a331c5b70e43b518aee8"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.1.0/silver-relay-v1.1.0-x86_64-unknown-linux-musl"
        sha256 "06e2912a74ef480e7cd21239257355ae43dde34266a8b5598acf415bd64ccb65"
      end
    end
  end

  def install
    # The downloads keep their release names, which carry the version and
    # the target; both are installed under the names people type.
    bin.install Dir["silver-v*"].first => "silver"
    resource("relay").stage do
      bin.install Dir["silver-relay-v*"].first => "silver-relay"
    end
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/silver --version")
  end
end
