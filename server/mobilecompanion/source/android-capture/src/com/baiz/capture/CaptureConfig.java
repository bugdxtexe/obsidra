package com.baiz.capture;

import org.json.JSONObject;

public final class CaptureConfig {
    public final String target, token, session;
    public final int port;
    public final boolean network;
    public CaptureConfig(String encoded) throws Exception {
        JSONObject data = new JSONObject(new String(android.util.Base64.decode(encoded, android.util.Base64.URL_SAFE | android.util.Base64.NO_WRAP), "UTF-8"));
        target = data.getString("target"); token = data.getString("token"); session = data.getString("session"); port = data.getInt("port"); network = data.optBoolean("network", false);
        if (!target.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+") || !token.matches("[a-f0-9]{64}") || !session.matches("[A-Za-z0-9_-]{1,100}") || port < 1024 || port > 65535) throw new IllegalArgumentException("无效的本地采集配置");
    }
}
