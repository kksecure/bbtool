package jslibs
import "testing"
func TestDetectNextVersion_Anchored(t *testing.T){
 // Positive: version just before the Next runtime error-boundary class.
 pos:=`a=1,J="13.5.6",Z=0;let C=class C extends w.default.Component{componentDidCatch(){}}`
 if v:=detectNextVersion([]byte(pos)); v!="13.5.6"{t.Errorf("pos got %q",v)}
 // Positive via __NEXT_DATA__ anchor.
 pos2:=`x.version="14.2.3";q();document.getElementById("__NEXT_DATA__").textContent`
 if v:=detectNextVersion([]byte(pos2)); v!="14.2.3"{t.Errorf("pos2 got %q",v)}
 // Negative: plain React app, no Next runtime structure.
 if v:=detectNextVersion([]byte(`class X extends React.Component{componentDidCatch(){}}`)); v!=""{t.Errorf("FP react: %q",v)}
 // Negative: a bare version with no Next anchor at all.
 if v:=detectNextVersion([]byte(`const VERSION="1.2.3";export default VERSION;`)); v!=""{t.Errorf("FP bare: %q",v)}
 // Negative: version far (>400) from the class.
 far:=`="9.9.9"`+string(make([]byte,600))+`Component{componentDidCatch`
 if v:=detectNextVersion([]byte(far)); v!=""{t.Errorf("FP far: %q",v)}
}
func TestDetectLibraries_NextIntegration(t *testing.T){
 body:=`J="13.5.6",Z=0;let C=class C extends w.default.Component{componentDidCatch(){}}`
 got:=DetectLibraries("https://x/_next/static/chunks/main.js",[]byte(body))
 if len(got)!=1||got[0].NpmName!="next"||got[0].Version!="13.5.6"{t.Errorf("got %+v",got)}
}
