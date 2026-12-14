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
			want: osRelease{ID: "ubuntu", VersionID: "24.04", IDLike: "debian"}, family: "dpkg", osv: "Ubuntu:24.04",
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
