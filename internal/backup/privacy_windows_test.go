package backup

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func windowsStore(root string) Store {
	return Store{Executable: func() (string, error) { return filepath.Join(root, "tropa.exe"), nil }}
}

func testAccount(t *testing.T) *windows.SID {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid
}

func setTestDACL(t *testing.T, path, extra string) {
	t.Helper()
	owner := testAccount(t)
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + owner.String() + ")(A;;FA;;;SY)" + extra)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsPrivateBackup(t *testing.T) {
	root := t.TempDir()
	setTestDACL(t, root, "(A;OICI;FR;;;WD)")
	f, err := windowsStore(root).Save("home", []byte("config"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Dir(f.Path), f.Path} {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		owner, _, err := sd.Owner()
		if err != nil || owner == nil || !owner.Equals(testAccount(t)) {
			t.Fatalf("unexpected owner for %s: %v", path, err)
		}
		if sddl := sd.String(); !strings.Contains(sddl, "D:P") || strings.Contains(sddl, ";;;WD)") {
			t.Fatalf("expected protected DACL without Everyone for %s: %s", path, sddl)
		}
	}
	if data, err := f.Load(); err != nil || string(data) != "config" {
		t.Fatalf("private backup round trip: %q, %v", data, err)
	}
}

func TestWindowsRejectsWideDirectory(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "backup")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	setTestDACL(t, path, "(A;;FR;;;WD)")
	if _, err := windowsStore(root).Save("home", []byte("config")); err == nil {
		t.Fatal("created backup in directory readable by Everyone")
	}
	if entries, err := os.ReadDir(path); err != nil || len(entries) != 0 {
		t.Fatalf("unsafe backup directory changed: %v, %v", entries, err)
	}
}

func TestWindowsRejectsWideFile(t *testing.T) {
	f, err := windowsStore(t.TempDir()).Save("home", []byte("config"))
	if err != nil {
		t.Fatal(err)
	}
	setTestDACL(t, f.Path, "(A;;FR;;;WD)")
	if _, err := f.Load(); err == nil {
		t.Fatal("loaded backup readable by Everyone")
	}
}

func TestWindowsPrivacyPolicy(t *testing.T) {
	user := testAccount(t)
	sid := user.String()
	for _, tc := range []struct {
		name  string
		dacl  string
		flags uint32
	}{
		{"volume without ACL support", "D:P(A;;FA;;;" + sid + ")", 0},
		{"missing DACL", "", windows.FILE_PERSISTENT_ACLS},
		{"null DACL", "D:PNO_ACCESS_CONTROL", windows.FILE_PERSISTENT_ACLS},
		{"empty DACL", "D:P", windows.FILE_PERSISTENT_ACLS},
		{"unprotected DACL", "D:(A;;FA;;;" + sid + ")", windows.FILE_PERSISTENT_ACLS},
		{"inherited ACE", "D:P(A;ID;FA;;;" + sid + ")", windows.FILE_PERSISTENT_ACLS},
		{"unsupported ACE", "D:P(D;;FR;;;WD)(A;;FA;;;" + sid + ")", windows.FILE_PERSISTENT_ACLS},
		{"untrusted owner", "D:P(A;;FA;;;" + sid + ")", windows.FILE_PERSISTENT_ACLS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := sid
			if tc.name == "untrusted owner" {
				owner = "WD"
			}
			sd, err := windows.SecurityDescriptorFromString("O:" + owner + tc.dacl)
			if err != nil {
				t.Fatal(err)
			}
			if err := checkWindowsPrivacy(tc.flags, sd, user); err == nil {
				t.Fatal("accepted unsafe backup permissions")
			}
		})
	}
}

func TestWindowsRejectsJunction(t *testing.T) {
	root := t.TempDir()
	target := t.TempDir()
	setTestDACL(t, target, "")
	args := `/d /c mklink /J "` + filepath.Join(root, "backup") + `" "` + target + `"`
	cmd := exec.Command("cmd.exe")
	cmd.SysProcAttr = &windows.SysProcAttr{CmdLine: `cmd.exe ` + args}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("create junction: %v: %s", err, out)
	}
	if _, err := windowsStore(root).Save("home", []byte("config")); err == nil {
		t.Fatal("saved backup through a junction")
	}
	if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
		t.Fatalf("junction target changed: %v, %v", entries, err)
	}
}
