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
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.3.0/silver-v1.3.0-aarch64-apple-darwin"
      sha256 "2f8d089affdc99da522d1593bca8492e76bb15c8092e9bb91567366e427155ce"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.3.0/silver-relay-v1.3.0-aarch64-apple-darwin"
        sha256 "e509b635574a7a9722e1767c97fd243ac44201360852aa1eb652de8795e5685d"
      end
    end
    on_intel do
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.3.0/silver-v1.3.0-x86_64-apple-darwin"
      sha256 "83825166d00e40bd2a58026a57ec4461ef49f17d45083443899801b0883e8170"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.3.0/silver-relay-v1.3.0-x86_64-apple-darwin"
        sha256 "68d09ed573b08f44cee2c1025664012676af77a5e360c796700dfc5d294b7f04"
      end
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.3.0/silver-v1.3.0-aarch64-unknown-linux-musl"
      sha256 "611df7e4afa61a0e9e01f5202c12c26f0ca168ca63abf4b9f29cd3aabe45ed68"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.3.0/silver-relay-v1.3.0-aarch64-unknown-linux-musl"
        sha256 "f842bbae9a2b5eab1a861e67be4b54faf080d8c582b39511e3201a02e4481e19"
      end
    end
    on_intel do
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.3.0/silver-v1.3.0-x86_64-unknown-linux-musl"
      sha256 "644e218835ec43a8559cb6e30f7a684c47722b1a3b6e138f65ad0041d82b8b40"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.3.0/silver-relay-v1.3.0-x86_64-unknown-linux-musl"
        sha256 "bfd13c24e53471abf67fe16ce58cbcc9105f6c50c9cb9b4b48f76f52b91f1746"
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
