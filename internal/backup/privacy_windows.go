package backup

import (
	"errors"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func windowsPath(path string) (*uint16, error) {
	full, err := windows.FullPath(path)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(full, `\\?\`) && !strings.HasPrefix(full, `\\.\`) {
		if unc, ok := strings.CutPrefix(full, `\\`); ok {
			full = `\\?\UNC\` + unc
		} else {
			full = `\\?\` + full
		}
	}
	return windows.UTF16PtrFromString(full)
}

func windowsBackupOwner() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid, nil
}

func privateSecurityAttributes(owner *windows.SID) (*windows.SecurityAttributes, error) {
	sid := owner.String()
	// Use a protected, explicit DACL, not the parent's inheritable permissions.
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")(A;;FA;;;SY)")
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}, nil
}

func createPrivateDir(path string) error {
	name, err := windowsPath(path)
	if err != nil {
		return err
	}
	owner, err := windowsBackupOwner()
	if err != nil {
		return err
	}
	sa, err := privateSecurityAttributes(owner)
	if err != nil {
		return err
	}
	return windows.CreateDirectory(name, sa)
}

func holdPrivateDir(path string) (func() error, error) {
	// Keep the verified directory open without delete sharing until the operation ends.
	h, err := openWindowsBackup(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, true, false)
	if err != nil {
		return nil, err
	}
	return func() error { return windows.CloseHandle(h) }, nil
}

func createPrivateFile(path string) (*os.File, error) {
	h, err := openWindowsBackup(path, windows.GENERIC_WRITE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, 0, false, true)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func openPrivateFile(path string) (*os.File, error) {
	h, err := openWindowsBackup(path, windows.GENERIC_READ, windows.FILE_SHARE_READ, false, false)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func openWindowsBackup(path string, access, share uint32, dir, create bool) (windows.Handle, error) {
	name, err := windowsPath(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	owner, err := windowsBackupOwner()
	if err != nil {
		return windows.InvalidHandle, err
	}
	var sa *windows.SecurityAttributes
	disposition := uint32(windows.OPEN_EXISTING)
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if dir {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	if create {
		disposition = windows.CREATE_NEW
		if sa, err = privateSecurityAttributes(owner); err != nil {
			return windows.InvalidHandle, err
		}
	}
	h, err := windows.CreateFile(name, access, share, sa, disposition, flags, 0)
	if err != nil {
		return windows.InvalidHandle, err
	}
	if err := checkWindowsBackup(h, dir, owner); err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, err
	}
	return h, nil
}

func checkWindowsBackup(h windows.Handle, dir bool, owner *windows.SID) error {
	kind, err := windows.GetFileType(h)
	if err != nil {
		return err
	}
	if kind != windows.FILE_TYPE_DISK {
		return errors.New("backup must be on a disk filesystem")
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir {
		return errors.New("unsafe backup file or directory (wrong type or reparse point)")
	}
	var fsFlags uint32
	if err := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &fsFlags, nil, 0); err != nil {
		return err
	}
	if fsFlags&windows.FILE_PERSISTENT_ACLS == 0 {
		return errWindowsBackupVolume
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	return checkWindowsPrivacy(fsFlags, sd, owner)
}

var errWindowsBackupVolume = errors.New("backup volume does not support persistent Windows ACLs")

func checkWindowsPrivacy(fsFlags uint32, sd *windows.SECURITY_DESCRIPTOR, owner *windows.SID) error {
	if fsFlags&windows.FILE_PERSISTENT_ACLS == 0 {
		return errWindowsBackupVolume
	}
	actualOwner, _, err := sd.Owner()
	if err != nil || actualOwner == nil || !actualOwner.Equals(owner) {
		return errors.New("backup must be owned by the account running Tropa")
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("backup must have a protected Windows DACL")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return errors.New("backup must have a nonempty Windows DACL")
	}
	// Win32 supplies a variable-length SID inline at SidStart in an allow ACE.
	// Reject other ACE layouts rather than interpreting their fields as a SID.
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			return errors.New("backup DACL contains an unsupported access rule")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(owner) && !sid.IsWellKnown(windows.WinLocalSystemSid) {
			return errors.New("backup DACL grants access outside the running account and LocalSystem")
		}
	}
	return nil
}
