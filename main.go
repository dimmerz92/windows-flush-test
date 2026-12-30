//go:build windows

// Windows-flush-test checks which flush makes a rename on NTFS survive a power cut, when a
// different process does the flushing. It needs administrator rights.
//
// It saves files on a small virtual disk and then copies the raw disk, which leaves out
// everything that Windows only has in memory. Each copy is what a power cut would have left.
// It mounts the copies afterwards, so that Windows recovers them, and looks at what is there.
//
// Usage:
//
//	windows-flush-test run <folder> <size>
//	windows-flush-test save <folder> <number> <size> <how>
//	windows-flush-test flush <path> <access>
//
// The size of the files matters, because NTFS keeps small ones inside its own file table.
package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	rounds     = 20
	diskMB     = 32
	drive      = `T:`
	store      = drive + `\store`
	footerSize = 512 // a fixed VHD is the raw disk followed by a footer
)

// A method is one way to make a rename durable.
type method struct {
	name   string
	rename string // "plain" or "through"
	flush  string // what the other process flushes, or empty for nothing
	access string // how it opens that, or "none" to open it for writing and not flush it
}

var methods = []method{
	{name: "nothing", rename: "plain"},
	{name: "folder opened but not flushed", rename: "plain", flush: store, access: "none"},
	{name: "folder", rename: "plain", flush: store, access: "write"},
	{name: "write through rename", rename: "through"},
	{name: "renamed file", rename: "plain", flush: store + `\head`, access: "write"},
	{name: "root of the drive", rename: "plain", flush: drive + `\`, access: "append"},
}

func main() {
	log.SetFlags(0)
	if len(os.Args) < 4 {
		log.Fatal("usage: windows-flush-test run|save|flush ...")
	}
	var err error
	switch args := os.Args[2:]; os.Args[1] {
	case "run":
		err = run(args[0], args[1])
	case "save":
		err = save(args[0], args[1], args[2], args[3])
	case "flush":
		err = flush(args[0], args[1])
	default:
		err = errors.New("unknown command")
	}
	if err != nil {
		// GitHub shows only one line of an error unless its line breaks are escaped.
		log.Fatalf("::error::%s: %s", os.Args[1], strings.NewReplacer("\r", "", "\n", "%0A").Replace(err.Error()))
	}
}

// save writes and flushes a data file and a new head, then renames the head into place.
func save(folder, number, size, how string) error {
	length, err := strconv.Atoi(size)
	if err != nil {
		return err
	}
	content := fmt.Sprintf("%-*s", length, number) // the number, then spaces
	if err := writeFile(filepath.Join(folder, "data-"+number), content); err != nil {
		return err
	}
	from, to := filepath.Join(folder, "head.tmp"), filepath.Join(folder, "head")
	if err := writeFile(from, content); err != nil {
		return err
	}
	const replaceExisting, writeThrough = 0x1, 0x8
	flags := uintptr(replaceExisting)
	if how == "through" {
		flags |= writeThrough
	}
	return moveFile(from, to, flags)
}

func writeFile(name, content string) error {
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	return errors.Join(err, f.Sync(), f.Close())
}

func moveFile(from, to string, flags uintptr) error {
	fromPtr, err := syscall.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	toPtr, err := syscall.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	move := syscall.NewLazyDLL("kernel32.dll").NewProc("MoveFileExW")
	for range 100 {
		var ok uintptr
		ok, _, err = move.Call(uintptr(unsafe.Pointer(fromPtr)), uintptr(unsafe.Pointer(toPtr)), flags)
		if ok != 0 {
			return nil
		}
		time.Sleep(20 * time.Millisecond) // a virus scanner can have the file open
	}
	return err
}

// flush calls FlushFileBuffers on a file, a folder, or a whole volume.
func flush(path, access string) error {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	rights := uint32(syscall.GENERIC_WRITE)
	if access == "append" {
		rights = syscall.FILE_APPEND_DATA
	}
	const share = syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE
	h, err := syscall.CreateFile(name, rights, share, nil, syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_BACKUP_SEMANTICS, 0) // folders can't be opened without the flag
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	if access == "none" {
		return syscall.CloseHandle(h)
	}
	return errors.Join(syscall.FlushFileBuffers(h), syscall.CloseHandle(h))
}

func run(folder, size string) error {
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}
	d, err := createDisk(filepath.Join(folder, "disk.vhd"), size)
	if err != nil {
		return err
	}
	number := 0
	for _, m := range methods {
		for range rounds {
			number++
			if err := cutPower(d, m, number, size, copyName(folder, number)); err != nil {
				return errors.Join(fmt.Errorf("%s: %w", m.name, err), detach(d.name))
			}
		}
	}
	// The copies look like the same disk to Windows, so only one can be mounted at a time.
	if err := detach(d.name); err != nil {
		return err
	}
	number = 0
	for i, m := range methods {
		heads, files := 0, 0
		for range rounds {
			number++
			head, file, err := inspect(copyName(folder, number), number)
			if err != nil {
				return fmt.Errorf("%s: %w", m.name, err)
			}
			heads += head
			files += file
		}
		fmt.Printf("::notice title=%s (%s bytes)::rename survived %d of %d, new file survived %d of %d\n",
			m.name, size, heads, rounds, files, rounds)
		if i == 0 && heads == rounds {
			return errors.New("every rename survived without a flush, so this test can't show anything")
		}
	}
	return nil
}

func copyName(folder string, number int) string {
	return filepath.Join(folder, fmt.Sprintf("copy-%d.vhd", number))
}

// A disk is a virtual one, kept in a file.
type disk struct {
	name   string // the file
	device string // the raw disk, once it's attached
	footer []byte // the end of the file
}

// createDisk makes and mounts a disk that has a store with one head in it.
func createDisk(name, size string) (disk, error) {
	if err := diskpart(fmt.Sprintf(`create vdisk file="%s" maximum=%d type=fixed`, name, diskMB)); err != nil {
		return disk{}, err
	}
	// Windows locks the file once the disk is attached.
	content, err := os.ReadFile(name)
	if err != nil {
		return disk{}, err
	}
	err = diskpart(selectDisk(name), "attach vdisk", "create partition primary",
		"format fs=ntfs quick", "assign letter="+drive[:1])
	if err != nil {
		return disk{}, err
	}
	number, err := exec.Command("powershell", "-NoProfile", "-Command",
		"(Get-Partition -DriveLetter "+drive[:1]+").DiskNumber").Output()
	if err != nil {
		return disk{}, err
	}
	if err := os.Mkdir(store, 0o755); err != nil {
		return disk{}, err
	}
	return disk{
		name:   name,
		device: `\\.\PhysicalDrive` + strings.TrimSpace(string(number)),
		footer: content[len(content)-footerSize:],
	}, save(store, "0", size, "plain")
}

// cutPower saves a head on top of one that is safely on the disk, flushes it as m says, and
// copies what the disk has at that moment.
func cutPower(d disk, m method, number int, size, name string) error {
	if err := flush(`\\.\`+drive, "write"); err != nil {
		return err
	}
	if err := self("save", store, strconv.Itoa(number), size, m.rename); err != nil {
		return err
	}
	if m.flush != "" {
		if err := self("flush", m.flush, m.access); err != nil {
			return err
		}
	}
	return copyDisk(d, name)
}

func copyDisk(d disk, name string) error {
	raw, err := os.Open(d.device)
	if err != nil {
		return err
	}
	content := make([]byte, diskMB<<20)
	_, err = io.ReadFull(raw, content)
	if err := errors.Join(err, raw.Close()); err != nil {
		return err
	}
	return os.WriteFile(name, append(content, d.footer...), 0o644)
}

// inspect mounts a copy, and counts whether its head and its data file are the new ones.
func inspect(name string, number int) (head, file int, err error) {
	if err := diskpart(selectDisk(name), "attach vdisk"); err != nil {
		return 0, 0, err
	}
	defer func() { err = errors.Join(err, detach(name), os.Remove(name)) }()
	if err := waitForDrive(name); err != nil {
		return 0, 0, err
	}
	content, err := os.ReadFile(filepath.Join(store, "head"))
	if err != nil {
		return 0, 0, err
	}
	switch strings.TrimSpace(string(content)) {
	case strconv.Itoa(number):
		head = 1
	case strconv.Itoa(number - 1):
	default:
		return 0, 0, fmt.Errorf("copy %d has head %q", number, content)
	}
	content, err = os.ReadFile(filepath.Join(store, fmt.Sprintf("data-%d", number)))
	if err == nil && strings.TrimSpace(string(content)) == strconv.Itoa(number) {
		file = 1
	}
	return head, file, nil
}

// waitForDrive gives the copy its letter if Windows hasn't, and waits until it's mounted.
func waitForDrive(name string) error {
	for i := range 100 {
		if _, err := os.Stat(store); err == nil {
			return nil
		}
		if i == 10 {
			err := diskpart(selectDisk(name), "select partition 1", "assign letter="+drive[:1])
			if err != nil {
				return err
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("the copy didn't mount")
}

func detach(name string) error {
	return diskpart(selectDisk(name), "detach vdisk")
}

func selectDisk(name string) string {
	return fmt.Sprintf(`select vdisk file="%s"`, name)
}

func self(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return command(exec.Command(exe, args...))
}

// diskpart runs a script from a file, because it only reports failures for those.
func diskpart(lines ...string) error {
	script := filepath.Join(os.TempDir(), "windows-flush-test.txt")
	if err := os.WriteFile(script, []byte(strings.Join(lines, "\r\n")), 0o644); err != nil {
		return err
	}
	err := command(exec.Command("diskpart", "/s", script))
	// On Windows Server 2022, diskpart sometimes crashes on its way out, after doing its work.
	const heapCorruption = 0xc0000374
	if exit, ok := errors.AsType[*exec.ExitError](err); ok && uint32(exit.ExitCode()) == heapCorruption {
		return nil
	}
	return err
}

func command(cmd *exec.Cmd) error {
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w\n%s", strings.Join(cmd.Args, " "), err, out)
	}
	return nil
}
