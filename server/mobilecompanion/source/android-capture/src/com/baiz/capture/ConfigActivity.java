package com.baiz.capture;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.widget.TextView;

// Only Android's DUMP permission holders (including ADB shell) may invoke this
// exported control activity. The public launcher ignores external configuration.
public final class ConfigActivity extends Activity {
    private String encoded;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        try {
            encoded = getIntent().getStringExtra("config");
            CaptureConfig c = new CaptureConfig(encoded);
            if ("stop".equals(getIntent().getStringExtra("action"))) {
                if (Relay.config != null && Relay.config.token.equals(c.token)) startService(new Intent(this, CaptureService.class).setAction("stop"));
                finish(); return;
            }
            if (Relay.config != null && !Relay.config.token.equals(c.token)) throw new IllegalStateException("设备已有其他采集会话，请先停止");
            getPackageManager().getApplicationInfo(c.target, 0);
            TextView text = new TextView(this); text.setPadding(30, 50, 30, 30); text.setText("Baiz 上线前审查\n\n仅采集测试 App：" + c.target + "\n\n数据只通过 ADB 发往本机，不连接第三方采集服务。请确认系统 VPN 授权。"); setContentView(text);
            Intent permission = VpnService.prepare(this);
            if (permission == null) onActivityResult(1, RESULT_OK, null); else startActivityForResult(permission, 1);
        } catch (Exception error) { TextView text = new TextView(this); text.setText("采集准备失败，请返回 Baiz 查看并重试。"); setContentView(text); }
    }
    @Override public void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code != 1 || result != RESULT_OK) { finish(); return; }
        startForegroundService(new Intent(this, CaptureService.class).putExtra("config", encoded)); finish();
    }
}
