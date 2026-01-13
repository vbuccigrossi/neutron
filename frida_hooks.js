Java.perform(function() {
    // Crypto: Cipher
    var Cipher = Java.use("javax.crypto.Cipher");
    Cipher.getInstance.overload('java.lang.String').implementation = function(alg) {
        console.log("Cipher.getInstance called with: " + alg);
        if (alg.match(/DES|MD5|SHA1|ECB|RC4/i)) {
            console.log("WARNING: Weak cryptography: " + alg);
        }
        return this.getInstance(alg);
    };

    // Crypto: SecretKeySpec
    var SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");
    SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function(key, alg) {
        var keyStr = new TextDecoder().decode(key);
        console.log("SecretKeySpec init with key: " + keyStr + " algorithm: " + alg);
        return this.$init(key, alg);
    };

    // Network: HttpURLConnection
    var HttpURLConnection = Java.use("java.net.HttpURLConnection");
    HttpURLConnection.connect.implementation = function() {
        var url = this.getURL().toString();
        console.log("HttpURLConnection.connect to: " + url);
        if (url.startsWith("http:")) {
            console.log("WARNING: Unencrypted HTTP: " + url);
        }
        return this.connect();
    };

    // Network: OkHttp
    var OkHttpClient = Java.use("okhttp3.OkHttpClient$Builder");
    OkHttpClient.build.implementation = function() {
        console.log("OkHttpClient built");
        return this.build();
    };
    var Request = Java.use("okhttp3.Request");
    Request.url.implementation = function() {
        var url = this.url().toString();
        console.log("OkHttp Request to: " + url);
        return this.url();
    };

    // Storage: FileOutputStream
    var FileOutputStream = Java.use("java.io.FileOutputStream");
    FileOutputStream.write.overload('[B').implementation = function(bytes) {
        var str = new TextDecoder().decode(bytes);
        console.log("FileOutputStream.write: " + str.substring(0, 100));
        if (str.match(/key|password|token/i)) {
            console.log("WARNING: Sensitive data in file: " + str.substring(0, 100));
        }
        return this.write(bytes);
    };

    // Storage: SharedPreferences
    var SharedPreferencesEditor = Java.use("android.content.SharedPreferences$Editor");
    SharedPreferencesEditor.putString.implementation = function(key, value) {
        console.log("SharedPreferences.putString: " + key + "=" + value);
        if (value.match(/key|password|token/i)) {
            console.log("WARNING: Sensitive data in SharedPreferences: " + value);
        }
        return this.putString(key, value);
    };

    // IPC: Intent
    var Intent = Java.use("android.content.Intent");
    Intent.putExtra.overload('java.lang.String', 'java.lang.String').implementation = function(key, value) {
        console.log("Intent.putExtra: " + key + "=" + value);
        return this.putExtra(key, value);
    };

    // Database: SQLite
    var SQLiteDatabase = Java.use("android.database.sqlite.SQLiteDatabase");
    SQLiteDatabase.execSQL.overload('java.lang.String').implementation = function(sql) {
        console.log("SQLiteDatabase.execSQL: " + sql);
        if (sql.match(/INSERT|UPDATE|DELETE/i) && sql.match(/key|password|token/i)) {
            console.log("WARNING: Sensitive data in SQL: " + sql);
        }
        return this.execSQL(sql);
    };

    // WebView
    var WebView = Java.use("android.webkit.WebView");
    WebView.loadUrl.overload('java.lang.String').implementation = function(url) {
        console.log("WebView.loadUrl: " + url);
        if (url.startsWith("http:")) {
            console.log("WARNING: Unencrypted WebView URL: " + url);
        }
        return this.loadUrl(url);
    };
    WebView.evaluateJavascript.implementation = function(script, callback) {
        console.log("WebView.evaluateJavascript: " + script);
        return this.evaluateJavascript(script, callback);
    };

    // Clipboard
    var ClipboardManager = Java.use("android.content.ClipboardManager");
    ClipboardManager.setPrimaryClip.implementation = function(clip) {
        var data = clip.getItemAt(0).getText().toString();
        console.log("ClipboardManager.setPrimaryClip: " + data);
        if (data.match(/key|password|token/i)) {
            console.log("WARNING: Sensitive data in clipboard: " + data);
        }
        return this.setPrimaryClip(clip);
    };

    // Reflection
    var Class = Java.use("java.lang.Class");
    Class.forName.overload('java.lang.String').implementation = function(className) {
        console.log("Class.forName: " + className);
        return this.forName(className);
    };

    // Dynamic Code Loading
    var DexClassLoader = Java.use("dalvik.system.DexClassLoader");
    DexClassLoader.$init.implementation = function(dexPath, optimizedDir, libPath, parent) {
        console.log("DexClassLoader init with dexPath: " + dexPath);
        return this.$init(dexPath, optimizedDir, libPath, parent);
    };

    // WhatsApp-specific (refined from Smali)
    try {
        var WhatsAppCrypto = Java.use("com.whatsapp.protocol.MessageKey"); // May be obfuscated, e.g., X.0aB
        WhatsAppCrypto.$init.implementation = function() {
            console.log("WhatsApp MessageKey initialized");
            return this.$init();
        };
    } catch (e) {}
    try {
        var WhatsAppNet = Java.use("com.whatsapp.network.HttpRequest"); // Guess from Smali
        WhatsAppNet.$init.implementation = function() {
            console.log("WhatsApp HttpRequest initialized");
            return this.$init();
        };
    } catch (e) {}
});
