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
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.0.0/silver-v1.0.0-aarch64-apple-darwin"
      sha256 "efaffdeb1b24035a576a1088426c4479fe8b0d6f10b6acd0e8246901019838ec"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.0.0/silver-relay-v1.0.0-aarch64-apple-darwin"
        sha256 "0c801148b497e3f30ba5be1355a1033cb707e6512c5a98a1880fd6267c135d76"
      end
    end
    on_intel do
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.0.0/silver-v1.0.0-x86_64-apple-darwin"
      sha256 "d6f65c6d3eccfd7a1e36464b1075eeb58fdb5d23bf0a1b371fee8e762471e3be"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.0.0/silver-relay-v1.0.0-x86_64-apple-darwin"
        sha256 "82ca04219fc422b74225c74b2da1fd54c013c88b5bea2228807f07e5f49f4333"
      end
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.0.0/silver-v1.0.0-aarch64-unknown-linux-musl"
      sha256 "1148da6a11864af06cf64cfae662094d5d3bbbcba9853843a9e5ca3902dbb7da"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.0.0/silver-relay-v1.0.0-aarch64-unknown-linux-musl"
        sha256 "539365c88a10bd94e31ffe317e95038495d2600d21a6132f4009caf986c6122a"
      end
    end
    on_intel do
      url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.0.0/silver-v1.0.0-x86_64-unknown-linux-musl"
      sha256 "bd80bfa1e71026f8a16ca131c07a07f3cf693188d7ffab20b18ae504259c5954"
      resource "relay" do
        url "https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/download/v1.0.0/silver-relay-v1.0.0-x86_64-unknown-linux-musl"
        sha256 "cb1b5f50bae8eafdccb099b2541bc7e4b38096c75c2b3d08eb8c648320aedfb3"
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
