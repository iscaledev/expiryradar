// Prints Formula/expiryradar.rb for iscaledev/homebrew-tap from a release's SHA256SUMS.
// Usage: node .github/formula.mjs <version> <SHA256SUMS>
import { readFileSync } from 'node:fs';

const [version, sumsFile] = process.argv.slice(2);
if (!version || !sumsFile || !/^\d+\.\d+\.\d+$/.test(version)) {
  console.error('usage: node .github/formula.mjs <x.y.z> <SHA256SUMS>');
  process.exit(2);
}
const sums = new Map(
  readFileSync(sumsFile, 'utf8')
    .trim()
    .split('\n')
    .map((line) => {
      const [hash, file] = line.trim().split(/\s+\*?/);
      return [file, hash];
    }),
);
const base = `https://github.com/iscaledev/expiryradar/releases/download/v${version}`;
const binary = (target) => {
  const file = `expiryradar-${target}`;
  const hash = sums.get(file);
  if (!hash) throw new Error(`${file} is not in ${sumsFile}`);
  return `      url "${base}/${file}"\n      sha256 "${hash}"`;
};

process.stdout.write(`# Written by the expiryradar release workflow; edits here are overwritten.
class Expiryradar < Formula
  desc "What expires in your AWS account, and when"
  homepage "https://github.com/iscaledev/expiryradar"
  version "${version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
${binary('darwin-arm64')}
    end
    on_intel do
${binary('darwin-x64')}
    end
  end

  on_linux do
    on_arm do
${binary('linux-arm64')}
    end
    on_intel do
${binary('linux-x64')}
    end
  end

  def install
    bin.install Dir["expiryradar-*"].first => "expiryradar"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/expiryradar --help")
  end
end
`);
