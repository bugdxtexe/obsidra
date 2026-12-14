// okhttp-unpin.js — ACTIVE TLS unpinning for OkHttp clients (Obsidra hook library).
//
// Bypasses OkHttp CertificatePinner checks and Android Conscrypt
// TrustManagerImpl.checkServerTrusted so app traffic can be routed through a
// MITM recording proxy with a locally trusted CA. This MUTATES app TLS
// validation: the resulting traffic says nothing about the app's own pinning
// posture (report the pinning separately, from static analysis), and the hooks
// themselves are tamper-detectable. Load BEFORE the app makes its first
// connection (spawn mode: frida -f), not into a long-running process.
//
// Every overload is hooked generically (all overloads of the named method),
// so OkHttp 3.x/4.x/5.x signature drift does not silently leave a live check
// behind. Lines are logged with the OBSIDRA_UNPIN: prefix; a final
// {kind:'ready', installed:N} summary (or 'unsupported' when no adapter
// hooked) mirrors network-observer.js.
Java.perform(function () {
  function emit(x) { console.log('OBSIDRA_UNPIN:' + JSON.stringify(x)); }
  let installed = 0;

  function hookAll(className, methodName, replacement, label) {
    try {
      const cls = Java.use(className);
      const method = cls[methodName];
      if (!method || !method.overloads) { emit({hook: label, status: 'no-method'}); return; }
      let n = 0;
      method.overloads.forEach(function (ov) {
        ov.implementation = replacement(ov);
        n++;
      });
      if (n > 0) { installed++; emit({hook: label, status: 'installed', overloads: n}); }
      else emit({hook: label, status: 'no-overloads'});
    } catch (e) {
      emit({hook: label, status: 'unavailable', error: String(e)});
    }
  }

  // OkHttp CertificatePinner.check(String, List<Certificate>) and
  // check(String, Certificate...) — both are void; dropping them disables
  // pin rejection for every client built with pinning.
  hookAll('okhttp3.CertificatePinner', 'check', function () {
    return function () { /* pinned check bypassed */ };
  }, 'okhttp3.CertificatePinner.check');

  // Conscrypt TrustManagerImpl.checkServerTrusted. Android 7+ adds a
  // List<X509Certificate>-returning overload (certs, authType, host) used by
  // the platform stack; the X509TrustManager void overload (certs, authType)
  // is what app-supplied trust managers delegate to. Return an empty list
  // for the former, nothing for the latter — decided by the overload's own
  // declared return type, not by argument count.
  hookAll('com.android.org.conscrypt.TrustManagerImpl', 'checkServerTrusted', function (ov) {
    return function () {
      let rt = '';
      try { rt = String(ov.returnType.className || ov.returnType || ''); } catch (_) {}
      if (rt.indexOf('java.util.List') !== -1) {
        return Java.use('java.util.ArrayList').$new();
      }
      return undefined;
    };
  }, 'TrustManagerImpl.checkServerTrusted');

  // OkHttp's own hostname verification (internal.tls in 4.x/5.x).
  hookAll('okhttp3.internal.tls.OkHostnameVerifier', 'verify', function (ov) {
    return function () {
      let rt = '';
      try { rt = String(ov.returnType.className || ov.returnType || ''); } catch (_) {}
      if (rt === 'boolean') return true;
      return undefined;
    };
  }, 'OkHostnameVerifier.verify');

  emit({kind: installed ? 'ready' : 'unsupported', installed: installed});
});
