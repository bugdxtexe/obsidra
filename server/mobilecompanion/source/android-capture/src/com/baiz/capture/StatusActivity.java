package com.baiz.capture;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

public final class StatusActivity extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this); layout.setOrientation(1); layout.setPadding(30, 50, 30, 30);
        TextView title = new TextView(this); title.setTextSize(23); title.setText("Baiz 设备助手"); layout.addView(title);
        TextView info = new TextView(this); info.setText(Relay.config == null ? "\n流量采集与界面控制已安装。当前待命，请从 Baiz Web 平台启动任务。" : "\n正在采集：" + Relay.config.target + "\n仅限当前选定 App，流量发往本机审计。"); layout.addView(info);
        Button stop = new Button(this); stop.setText("停止本机采集"); stop.setEnabled(Relay.config != null); stop.setOnClickListener(v -> { startService(new Intent(this, CaptureService.class).setAction("stop")); finish(); }); layout.addView(stop);
        setContentView(layout);
    }
}
