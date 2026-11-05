package scope
import "testing"
func TestRegistrableApex(t *testing.T){
 cases:=map[string]string{
  "www.edutech.zone":"edutech.zone",
  "edutech.zone":"edutech.zone",
  "pre-prodapi.edutech.zone":"edutech.zone",
  "a.b.co.uk":"b.co.uk",
  "example.com":"example.com",
  "10.0.0.1":"10.0.0.1",
 }
 for in,want:=range cases{ if got:=RegistrableApex(in);got!=want{t.Errorf("RegistrableApex(%q)=%q want %q",in,got,want)} }
}
func TestAllowed_ApexSubtreeWhenTargetIsSubdomain(t *testing.T){
 m:=New(Scope{RootDomain:"www.edutech.zone"})
 for _,h:=range []string{"www.edutech.zone","edutech.zone","pre-prodapi.edutech.zone","pre-prodchat.edutech.zone"}{
  if !m.Allowed(h){t.Errorf("expected %s allowed under www.edutech.zone target",h)}
 }
 if m.Allowed("edutech.zone.evil.com"){t.Errorf("unrelated host must not be allowed")}
 if m.Allowed("notedutech.zone"){t.Errorf("sibling apex must not be allowed")}
 if m.EnumerationRoot()!="edutech.zone"{t.Errorf("enum root = %q",m.EnumerationRoot())}
}
func TestAllowed_SingleHostOnlyStaysNarrow(t *testing.T){
 m:=New(Scope{RootDomain:"www.edutech.zone",SingleHostOnly:true})
 if m.Allowed("pre-prodapi.edutech.zone"){t.Errorf("single-host-only must NOT allow apex subtree")}
 if !m.Allowed("www.edutech.zone"){t.Errorf("single-host-only must allow the host itself")}
 if m.EnumerationRoot()!="www.edutech.zone"{t.Errorf("enum root under single-host = %q",m.EnumerationRoot())}
}
func TestAllowed_ApexTargetUnchanged(t *testing.T){
 m:=New(Scope{RootDomain:"edutech.zone"})
 if !m.Allowed("api.edutech.zone"){t.Errorf("apex target should allow its subdomains")}
 if m.Allowed("evil.com"){t.Errorf("unrelated not allowed")}
}
