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
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.2.0/silver-v1.2.0-aarch64-apple-darwin"
      sha256 "c945d5217417b118734ac81b8bfb4148d90586459ee702183385462a3ff3bc8b"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.2.0/silver-relay-v1.2.0-aarch64-apple-darwin"
        sha256 "2a9252e13f1c089ff7e82227a4a6f78c382e14879c90968acfc6fd14d4a9d6fa"
      end
    end
    on_intel do
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.2.0/silver-v1.2.0-x86_64-apple-darwin"
      sha256 "91fdc0ac1e70f2e453a1fa6af9034124c0d2a05492acfd04f42245630d0922a0"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.2.0/silver-relay-v1.2.0-x86_64-apple-darwin"
        sha256 "9c68cb6ec8ee9c027d33cfbfd963aba721f19f79dfe2a1773d0464b5a30a54a5"
      end
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.2.0/silver-v1.2.0-aarch64-unknown-linux-musl"
      sha256 "37dc11fd8ab0c31e4ae449ef304c3c3b6c0f2f96a5d68bd72a224ed9b1670fb3"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.2.0/silver-relay-v1.2.0-aarch64-unknown-linux-musl"
        sha256 "b413b82407a22e204b3d8f0c8527af8ec7d34d368626a3c05ff469499f74a2bb"
      end
    end
    on_intel do
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.2.0/silver-v1.2.0-x86_64-unknown-linux-musl"
      sha256 "79c15e7e7c8e130347a5f32de9c28260b0f39702a8487d3cdb0ccd9bfe34d06c"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.2.0/silver-relay-v1.2.0-x86_64-unknown-linux-musl"
        sha256 "fd16f15bba63fcac2370d57f39f50746c164c6b9251de5faee1e1d0a9ac8b18b"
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
