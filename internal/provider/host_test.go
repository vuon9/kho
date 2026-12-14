package provider

import "testing"

func TestParseOSRelease(t *testing.T) {
	tests := []struct {
		id     string
		in     string
		want   osRelease
		family string
		osv    string
	}{
		{
			id:   "debian release",
			in:   "# a comment\nNAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\n",
			want: osRelease{ID: "debian", VersionID: "12"}, family: "dpkg", osv: "Debian:12",
		},
		{
			id:   "ubuntu release",
			in:   "ID=ubuntu\nID_LIKE=debian\nVERSION_ID='24.04'\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
			want: osRelease{ID: "ubuntu", VersionID: "24.04", IDLike: "debian"}, family: "dpkg", osv: "Ubuntu:24.04:LTS",
		},
		{
			id:   "a non-lts ubuntu release has no lts suffix",
			in:   "ID=ubuntu\nVERSION_ID=\"25.10\"\n",
			want: osRelease{ID: "ubuntu", VersionID: "25.10"}, family: "dpkg", osv: "Ubuntu:25.10",
		},
		{
			id:   "fedora has a package manager but no OSV ecosystem",
			in:   "ID=fedora\nVERSION_ID=45\n",
			want: osRelease{ID: "fedora", VersionID: "45"}, family: "dnf",
		},
		{
			id:   "rocky reaches dnf through ID_LIKE",
			in:   "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.6\n",
			want: osRelease{ID: "rocky", VersionID: "9.6", IDLike: "rhel centos fedora"}, family: "dnf",
		},
		{
			id:   "a ubuntu derivative keeps dpkg but gets no ecosystem claim",
			in:   "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=22\n",
			want: osRelease{ID: "linuxmint", VersionID: "22", IDLike: "ubuntu debian"}, family: "dpkg",
		},
		{
			id:   "a rolling release has no OSV name",
			in:   "ID=debian\nVERSION_ID=sid\n",
			want: osRelease{ID: "debian", VersionID: "sid"}, family: "dpkg",
		},
		{
			id:   "a host with no os-release",
			in:   "",
			want: osRelease{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got := parseOSRelease(tt.in)
			if got != tt.want {
				t.Errorf("parseOSRelease = %+v, want %+v", got, tt.want)
			}
			if got.family() != tt.family {
				t.Errorf("family = %q, want %q", got.family(), tt.family)
			}
			if got.osv() != tt.osv {
				t.Errorf("osv = %q, want %q", got.osv(), tt.osv)
			}
		})
	}
}

func TestDnfAppliesOnlyOnDnf5Fedora(t *testing.T) {
	original := hostOS
	t.Cleanup(func() { hostOS = original })
	tests := []struct {
		id   string
		host osRelease
		want bool
	}{
		{"Fedora 45 uses dnf5", osRelease{ID: "fedora", VersionID: "45"}, true},
		{"Fedora 40 still uses dnf4", osRelease{ID: "fedora", VersionID: "40"}, false},
		{"a Rocky release ships dnf4", osRelease{ID: "rocky", VersionID: "9.6", IDLike: "rhel centos fedora"}, false},
		{"a Debian host has no dnf provider", osRelease{ID: "debian", VersionID: "12"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			hostOS = func() osRelease { return tt.host }
			if got := (Dnf{}).Applies(); got != tt.want {
				t.Errorf("Dnf.Applies() = %v, want %v", got, tt.want)
			}
		})
	}
}
