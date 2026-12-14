// trustmanager-unpin.js — ACTIVE generic TLS bypass (Obsidra hook library).
//
// For apps that do not use OkHttp (HttpURLConnection, custom SSLContext
// stacks, WebView): installs a permissive X509TrustManager and swaps it into
// SSLContext.init, bypasses Conscrypt TrustManagerImpl.checkServerTrusted
// (the platform default trust manager), neutralises default hostname
// verification, and proceeds past WebView SSL errors. This MUTATES app TLS
// validation: traffic captured afterwards is evidence about the API behind
// the app, never about the app's own TLS posture — report pinning/validation
// from static analysis instead. Load in spawn mode before first connection.
//
// Lines are logged with the OBSIDRA_UNPIN: prefix and a final
// {kind:'ready', installed:N} summary, mirroring okhttp-unpin.js. For OkHttp
// CertificatePinner specifically, use okhttp-unpin.js (both may be loaded
// together; hooking TrustManagerImpl twice is harmless).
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

  function returnTypeName(ov) {
    try { return String(ov.returnType.className || ov.returnType || ''); } catch (_) { return ''; }
  }

  // Permissive X509TrustManager installed into SSLContext.init. Registered
  // under a fixed name; if the script is re-injected into the same process,
  // reuse the existing registration instead of failing.
  let permissive = null;
  try {
    permissive = Java.use('org.obsidra.TrustAllManager');
  } catch (_) {
    try {
      permissive = Java.registerClass({
        name: 'org.obsidra.TrustAllManager',
        implements: ['javax.net.ssl.X509TrustManager'],
        methods: {
          checkClientTrusted: function () { /* accept any client chain */ },
          checkServerTrusted: function () { /* accept any server chain */ },
          getAcceptedIssuers: function () {
            return Java.array('java.security.cert.X509Certificate', []);
          }
        }
      });
      installed++;
      emit({hook: 'X509TrustManager.registerClass', status: 'installed'});
    } catch (e) {
      emit({hook: 'X509TrustManager.registerClass', status: 'unavailable', error: String(e)});
    }
  }

  // SSLContext.init(KeyManager[], TrustManager[], SecureRandom): when the app
  // supplies its own trust managers, replace them with the permissive one.
  // Passing a null array keeps the platform default, which the
  // TrustManagerImpl hook below already bypasses.
  if (permissive) {
    hookAll('javax.net.ssl.SSLContext', 'init', function (ov) {
      return function (km, tm, sr) {
        if (tm !== null && tm !== undefined) {
          const replacement = Java.array('javax.net.ssl.TrustManager', [permissive.$new()]);
          return ov.call(this, km, replacement, sr);
        }
        return ov.call(this, km, tm, sr);
      };
    }, 'SSLContext.init');
  }

  // Platform default trust manager (Conscrypt). Same bypass as
  // okhttp-unpin.js: empty list for the List-returning overload, no-op for
  // the void X509TrustManager overload.
  hookAll('com.android.org.conscrypt.TrustManagerImpl', 'checkServerTrusted', function (ov) {
    return function () {
      if (returnTypeName(ov).indexOf('java.util.List') !== -1) {
        return Java.use('java.util.ArrayList').$new();
      }
      return undefined;
    };
  }, 'TrustManagerImpl.checkServerTrusted');

  // Default hostname verification is process-global: swallow re-installation
  // of a verifying HostnameVerifier via HttpsURLConnection.
  hookAll('javax.net.ssl.HttpsURLConnection', 'setDefaultHostnameVerifier', function () {
    return function () { emit({hook: 'HttpsURLConnection.setDefaultHostnameVerifier', status: 'swallowed'}); };
  }, 'HttpsURLConnection.setDefaultHostnameVerifier');

  // Legacy Apache HttpClient verifier (pre-OkHttp stacks, still shipped in
  // some bundled libraries): every boolean verify overload accepts.
  hookAll('org.apache.http.conn.ssl.AbstractVerifier', 'verify', function (ov) {
    return function () {
      if (returnTypeName(ov) === 'boolean') return true;
      return undefined;
    };
  }, 'AbstractVerifier.verify');

  // WebView: proceed past SSL errors instead of failing the load. (Only the
  // error-viewing decision is bypassed; content still loads over the
  // instrumented connection.)
  try {
    const WebViewClient = Java.use('android.webkit.WebViewClient');
    const onErr = WebViewClient.onReceivedSslError;
    let n = 0;
    onErr.overloads.forEach(function (ov) {
      ov.implementation = function (view, handler, error) {
        try { handler.proceed(); } catch (_) {}
        n++;
      };
    });
    if (n > 0) { installed++; emit({hook: 'WebViewClient.onReceivedSslError', status: 'installed', overloads: n}); }
  } catch (e) {
    emit({hook: 'WebViewClient.onReceivedSslError', status: 'unavailable', error: String(e)});
  }

  emit({kind: installed ? 'ready' : 'unsupported', installed: installed});
});
