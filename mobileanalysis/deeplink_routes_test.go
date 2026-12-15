package mobileanalysis

import "testing"

// Biaz's DeepLinkRoute keeps the owning component, autoVerify and path
// constraints so a static route can be fed to a runtime probe. Obsidra's flat
// DeepLink previously dropped pathPattern (only path/pathPrefix were read) and
// did not record which component owns the filter.
func TestAnalyzeCapturesRoutePathPatternAndOwner(t *testing.T) {
	manifest := `<?xml version="1.0" encoding="utf-8"?>
<manifest package="com.example.routes" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="36"/>
  <application>
    <activity android:name="com.example.SplashActivity" android:exported="true">
      <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="store.example.com" android:pathPrefix="/shop"/>
        <data android:scheme="https" android:host="store.example.com" android:pathPattern="/product/.*"/>
        <data android:scheme="exampleapp" android:host="open"/>
      </intent-filter>
    </activity>
    <activity android:name="com.example.InternalDeepLinkActivity">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="internal.example.com"/>
      </intent-filter>
    </activity>
  </application>
</manifest>`
	apk := buildTestZip(t, map[string][]byte{"AndroidManifest.xml": []byte(manifest)})
	rep, err := AnalyzeArchive(apk, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var route *DeepLink
	var prefixRoute *DeepLink
	for i := range rep.DeepLinks {
		dl := &rep.DeepLinks[i]
		if dl.Host == "internal.example.com" {
			t.Fatalf("non-exported activity's deep link must not be listed as externally deliverable: %+v", rep.DeepLinks)
		}
		if dl.Host == "store.example.com" && dl.PathPattern == "/product/.*" {
			route = dl
		}
		if dl.Host == "store.example.com" && dl.PathPrefix == "/shop" {
			prefixRoute = dl
		}
	}
	if route == nil || prefixRoute == nil {
		t.Fatalf("pathPattern/pathPrefix routes missing: %+v", rep.DeepLinks)
	}
	if route.Scheme != "https" || route.Path != "/product/.*" {
		t.Fatalf("pathPattern route not captured with a probe-usable Path: %+v", route)
	}
	if route.Component != "com.example.routes/com.example.SplashActivity" || !route.AutoVerify {
		t.Fatalf("route owner/autoVerify lost: %+v", route)
	}
	if prefixRoute.Component != "com.example.routes/com.example.SplashActivity" || !prefixRoute.AutoVerify {
		t.Fatalf("pathPrefix route owner/autoVerify lost: %+v", prefixRoute)
	}
	for _, c := range rep.ExportedComponents {
		if c.Name == "com.example.InternalDeepLinkActivity" {
			t.Fatalf("non-exported activity reported as exported: %+v", rep.ExportedComponents)
		}
	}
}

// Manifests almost always declare component names relative to the package
// (".RelativeActivity"). The static output must qualify them into the flattened
// "<package>/<class>" form mobile_deeplink_probe and `am start -n` accept;
// otherwise the probe rejects the route owner handed to it.
func TestAnalyzeQualifiesRelativeRouteOwnerForProbe(t *testing.T) {
	manifest := `<?xml version="1.0" encoding="utf-8"?>
<manifest package="com.example.routes">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="36"/>
  <application>
    <activity android:name=".RelativeActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="relative.example.com" android:path="/open"/>
      </intent-filter>
    </activity>
    <activity android:name="RelativeNoDot" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="exampleapp" android:host="nodot"/>
      </intent-filter>
    </activity>
  </application>
</manifest>`
	apk := buildTestZip(t, map[string][]byte{"AndroidManifest.xml": []byte(manifest)})
	rep, err := AnalyzeArchive(apk, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"relative.example.com": "com.example.routes/com.example.routes.RelativeActivity",
		"nodot":                "com.example.routes/com.example.routes.RelativeNoDot",
	}
	seen := map[string]bool{}
	for _, dl := range rep.DeepLinks {
		if w, ok := want[dl.Host]; ok {
			if dl.Component != w {
				t.Fatalf("relative route owner = %q, want qualified %q", dl.Component, w)
			}
			seen[dl.Host] = true
		}
	}
	if len(seen) != len(want) {
		t.Fatalf("relative routes = %+v (seen %v), want both qualified", rep.DeepLinks, seen)
	}
	for _, c := range rep.ExportedComponents {
		if c.Name == ".RelativeActivity" || c.Name == "RelativeNoDot" {
			t.Fatalf("exported component kept unqualified manifest name: %+v", c)
		}
	}
}
