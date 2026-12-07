package integrity_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/deckhouse/delivery-kit-sdk/pkg/integrity"
)

func versionOutput(version string) string {
	return "mkfs.erofs (erofs-utils) " + version + "\navailable compressors: lz4\n"
}

// fakeMkfs puts a mkfs.erofs into PATH that prints versionOutput for --version
// and otherwise writes an empty image to its last argument.
func fakeMkfs(versionOutput string) {
	dir := GinkgoT().TempDir()
	Expect(os.WriteFile(filepath.Join(dir, "version.txt"), []byte(versionOutput), 0o644)).To(Succeed())
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = --version ]; then cat '" + filepath.Join(dir, "version.txt") + "'; exit 0; fi\n" +
		"cat >/dev/null\n" +
		"for last; do :; done\n" +
		": > \"$last\"\n"
	Expect(os.WriteFile(filepath.Join(dir, "mkfs.erofs"), []byte(script), 0o755)).To(Succeed())
	GinkgoT().Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func createErofsImage() (string, error) {
	out := filepath.Join(GinkgoT().TempDir(), "layer.erofs.img")
	return out, integrity.CreateErofsImage(context.Background(), bytes.NewReader(nil), out, "0")
}

var _ = Describe("CreateErofsImage mkfs.erofs version check", func() {
	DescribeTable("accepts 1.8.10 and builds labeled erofs-compat-1.8.10",
		func(output string) {
			fakeMkfs(output)

			out, err := createErofsImage()
			Expect(err).To(Succeed())
			Expect(out).To(BeAnExistingFile())
		},
		Entry("1.8.10", versionOutput("1.8.10")),
		Entry("1.8.10 built from an untagged commit", versionOutput("1.8.10-g0123abcd")),
		Entry("labeled as a pre-release suffix", versionOutput("1.9.4-erofs-compat-1.8.10")),
		Entry("labeled as build metadata", versionOutput("1.9.4+erofs-compat-1.8.10")),
		Entry("other output before the version line", "warning: something\n"+versionOutput("1.8.10")),
	)

	DescribeTable("rejects other versions without running mkfs.erofs",
		func(output, reported string) {
			fakeMkfs(output)

			out, err := createErofsImage()
			Expect(err).To(MatchError("mkfs.erofs version " + reported + " is neither 1.8.10 nor labeled erofs-compat-1.8.10"))
			Expect(out).NotTo(BeAnExistingFile())
		},
		Entry("plain 1.9.4", versionOutput("1.9.4"), "1.9.4"),
		Entry("misspelled label", versionOutput("1.9.4-erofs-compact-1.8.10"), "1.9.4-erofs-compact-1.8.10"),
		Entry("label for another reference version", versionOutput("1.9.4-erofs-compat-1.9.4"), "1.9.4-erofs-compat-1.9.4"),
		Entry("label with trailing characters", versionOutput("1.9.4-erofs-compat-1.8.10.1"), "1.9.4-erofs-compat-1.8.10.1"),
		Entry("label not attached to the version", versionOutput("1.9.4 erofs-compat-1.8.10"), "undefined"),
		Entry("two-component version whose suffix mentions 1.8.10", versionOutput("1.9-erofs-compact-1.8.10"), "undefined"),
		Entry("1.8.10 only outside the version line", versionOutput("1.9.4")+"libfoo 1.8.10\n", "1.9.4"),
		Entry("no version line", "unknown\n", "undefined"),
	)

	It("rejects a missing mkfs.erofs", func() {
		GinkgoT().Setenv("PATH", GinkgoT().TempDir())

		_, err := createErofsImage()
		Expect(err).To(MatchError(ContainSubstring("mkfs.erofs version undefined (error: ")))
	})
})
