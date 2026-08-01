package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/text/encoding/simplifiedchinese"
)

type Zip struct {
	*zip.Writer
}

func sanitizedName(filename string) string {
	if len(filename) > 1 && filename[1] == ':' &&
		runtime.GOOS == "windows" {
		filename = filename[2:]
	}
	filename = strings.TrimLeft(strings.ReplaceAll(filename, `\`, "/"), `/`)
	filename = filepath.ToSlash(filename)
	filename = filepath.Clean(filename)
	return filename
}

func statFile(filename string) (info os.FileInfo, reader io.ReadCloser, err error) {
	info, err = os.Lstat(filename)
	if err != nil {
		return
	}
	// content
	if info.Mode()&os.ModeSymlink != 0 {
		var target string
		target, err = os.Readlink(filename)
		if err != nil {
			return
		}
		reader = io.NopCloser(bytes.NewBuffer([]byte(target)))
	} else if !info.IsDir() {
		reader, err = os.Open(filename)
		if err != nil {
			return
		}
	} else {
		reader = io.NopCloser(bytes.NewBuffer(nil))
	}
	return
}

func (z *Zip) Add(relpath, abspath string) error {
	info, rdc, err := statFile(abspath)
	if err != nil {
		return err
	}
	defer rdc.Close()

	hdr, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}
	hdr.Name = sanitizedName(relpath)
	if info.IsDir() {
		hdr.Name += "/"
	}
	hdr.Method = zip.Deflate // compress method
	writer, err := z.CreateHeader(hdr)
	if err != nil {
		return err
	}
	_, err = io.Copy(writer, rdc)
	return err
}

// CompressToZip streams rootDir as a zip archive. skip, when non nil, is asked
// about every entry; returning true leaves it out of the archive.
func CompressToZip(w http.ResponseWriter, rootDir string, skip func(path string) bool) {
	rootDir = filepath.Clean(rootDir)
	zipFileName := filepath.Base(rootDir) + ".zip"

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+zipFileName+`"`)

	zw := &Zip{Writer: zip.NewWriter(w)}
	defer zw.Close()

	err := filepath.Walk(rootDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		zipPath := path[len(rootDir):]
		if info.Name() == YAMLCONF { // ignore .ghs.yml for security
			return nil
		}
		if skip != nil && skip(path) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		return zw.Add(zipPath, path)
	})
	if err != nil {
		// The response body is already half written, so this can only be logged.
		log.Printf("WARN: archive %s: %v", strconv.Quote(rootDir), err)
	}
}

const (
	// maxUnzipEntries / maxUnzipTotalSize guard against zip bombs.
	maxUnzipEntries   = 10000
	maxUnzipTotalSize = int64(4) << 30 // 4GiB
)

// decodeZipEntryName decodes the entry name stored in the zip header.
// When the UTF-8 flag (bit 11) is not set, the name is very likely GBK/GB18030
// (this is what Windows/WinRAR produces in Chinese locales).
//
// IMPORTANT: decoding must happen on the *entry name only*, before it is joined
// with the destination directory. The old code decoded the already-joined
// absolute path, which both corrupted the destination prefix and made the
// safety check operate on a different string than the one actually written.
func decodeZipEntryName(f *zip.File) string {
	name := f.Name
	if f.Flags&(1<<11) == 0 { // not UTF-8, try GB18030
		// Ref: https://studygolang.com/articles/3114
		if decoded, err := simplifiedchinese.GB18030.NewDecoder().String(name); err == nil {
			name = decoded
		}
	}
	return name
}

func unzipFile(filename, dest string) error {
	zr, err := zip.OpenReader(filename)
	if err != nil {
		return err
	}
	defer zr.Close()

	if dest == "" {
		dest = filepath.Dir(filename)
	}
	destAbs, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	destAbs = filepath.Clean(destAbs)

	if len(zr.File) > maxUnzipEntries {
		return fmt.Errorf("zip has too many entries: %d (max %d)", len(zr.File), maxUnzipEntries)
	}

	var written int64
	for _, f := range zr.File {
		// Never materialize symlinks from an uploaded archive: a symlink is a
		// second way out of the destination directory.
		if f.Mode()&os.ModeSymlink != 0 {
			log.Printf("unzip: skip symlink entry %s", strconv.Quote(f.Name))
			continue
		}

		name := sanitizedName(decodeZipEntryName(f))
		if name == "" || name == "." || name == string(filepath.Separator) {
			continue
		}
		// ignore .ghs.yml
		if filepath.Base(name) == YAMLCONF {
			continue
		}

		fpath := filepath.Join(destAbs, name)
		// Zip Slip guard: the resolved target must stay inside dest.
		if !isPathWithin(fpath, destAbs) || fpath == destAbs {
			log.Printf("unzip: skip entry escaping destination: %s", strconv.Quote(f.Name))
			continue
		}

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(fpath, 0755); err != nil {
				return err
			}
			continue
		}

		n, err := writeZipEntry(f, fpath, maxUnzipTotalSize-written)
		written += n
		if err != nil {
			return err
		}
	}
	return nil
}

// writeZipEntry extracts one regular file entry, refusing to write more than
// `budget` bytes so that a highly compressed archive cannot fill the disk.
func writeZipEntry(f *zip.File, fpath string, budget int64) (int64, error) {
	if budget <= 0 {
		return 0, fmt.Errorf("unzip: uncompressed size exceeds limit of %d bytes", maxUnzipTotalSize)
	}
	if err := os.MkdirAll(filepath.Dir(fpath), 0755); err != nil {
		return 0, err
	}

	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer rc.Close()

	// Keep the archive mode but drop setuid/setgid/sticky and group/other write
	// bits. Not every zip records a unix mode (DOS/Windows produced archives
	// carry perm 0), and masking that would produce an unreadable 0000, so fall
	// back to a plain 0644 instead.
	//
	// Archives that *do* record a mode keep it, deliberately - python's
	// ZipFile.writestr() for instance stamps every entry 0600, and those files
	// are meant to stay owner-only. The unzipping process is their owner, so its
	// own read/write access is unaffected either way. See "已知限制" in README.
	mode := f.Mode().Perm()
	if mode == 0 {
		mode = 0644
	} else {
		mode &= 0755
	}
	outFile, err := os.OpenFile(fpath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return 0, err
	}
	// Copy at most budget+1 bytes: reading one byte past the budget tells us the
	// archive is over the limit without ever writing an unbounded amount.
	n, err := io.CopyN(outFile, rc, budget+1)
	closeErr := outFile.Close()
	if err == io.EOF {
		err = nil
	}
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return n, err
	}
	if n > budget {
		os.Remove(fpath)
		return budget, fmt.Errorf("unzip: uncompressed size exceeds limit of %d bytes", maxUnzipTotalSize)
	}
	return n, nil
}
