package com.baiz.capture;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.accessibilityservice.AccessibilityService;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.Bundle;
import android.view.Display;
import android.content.Context;
import android.os.ParcelFileDescriptor;
import java.io.FileInputStream;
import java.io.ByteArrayOutputStream;
import android.app.UiAutomation;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Rect;
import android.os.SystemClock;
import android.util.Base64;
import android.util.DisplayMetrics;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.KeyCharacterMap;
import android.view.MotionEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;
import org.json.JSONArray;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

// Loaded from the single companion APK by ADB app_process. This short-lived
// shell process streams its result without remote temporary files and never instruments or force-stops the VPN package or target.
public final class UiRunner {
    private JSONObject request;
    private UiAutomation ui;
    private String target, nonce;
    private byte[] png, jpeg;
    private final ArrayList<AccessibilityNodeInfo> retained = new ArrayList<>();

    public static void main(String[] args) {
        // Even if the host disappears, release the automation connection in 45s.
        Thread expiry = new Thread(() -> {
            SystemClock.sleep(45000);
            System.exit(124);
        }, "baiz-ui-expiry");
        expiry.setDaemon(true); expiry.start();
        if (Looper.myLooper() == null) Looper.prepareMainLooper();
        UiRunner runner = new UiRunner();
        HandlerThread callbacks = new HandlerThread("baiz-ui-callbacks");
        callbacks.start();
        try {
            if (args.length != 1) throw new IllegalArgumentException();
            byte[] raw = Base64.decode(args[0], Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            if (raw.length > 16384) throw new IllegalArgumentException();
            runner.request = new JSONObject(new String(raw, StandardCharsets.UTF_8));
            runner.target = runner.request.getString("package"); runner.nonce = runner.request.getString("nonce");
            if (!runner.target.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+") || !runner.nonce.matches("[a-f0-9]{32}")) throw new IllegalArgumentException();
            Class<?> connectionType = Class.forName("android.app.IUiAutomationConnection");
            Object connection = Class.forName("android.app.UiAutomationConnection").getConstructor().newInstance();
            runner.ui = UiAutomation.class.getConstructor(Looper.class, connectionType).newInstance(callbacks.getLooper(), connection);
            UiAutomation.class.getMethod("connect", int.class).invoke(runner.ui, UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES);
            runner.run();
        } catch (Throwable error) {
            System.err.println("baiz_ui_setup_failed:" + error.getClass().getSimpleName());
            System.exit(1);
        } finally {
            if (runner.ui != null) try { UiAutomation.class.getMethod("disconnect").invoke(runner.ui); } catch (Exception ignored) {}
            callbacks.quitSafely();
        }
        System.exit(0);
    }

    private void run() {
        JSONObject result = new JSONObject();
        boolean delivered = false;
        try {
            AccessibilityServiceInfo service = ui.getServiceInfo();
            service.flags |= AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS | AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS;
            ui.setServiceInfo(service);
            String action = request.optString("action", "observe");
            if ("open_url".equals(action)) {
                String source = request.optString("url", "");
                if (!source.matches("https?://[^\\s'\"<>\\\\]{1,1024}")) throw new Rejected("invalid_url");
                if (!controlledBrowser(target)) throw new Rejected("open_url_requires_controlled_browser");
                try (ParcelFileDescriptor fd = ui.executeShellCommand("am start --user 0 -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -p " + target + " -d '" + source + "'");
                     FileInputStream input = new FileInputStream(fd.getFileDescriptor())) {
                    byte[] buffer = new byte[1024]; while (input.read(buffer) != -1) {}
                }
                delivered = true;
                if (!awaitForeground(12000)) throw new Rejected("browser_foreground_timeout");
            } else if ("launch".equals(action)) {
                Context context = systemContext();
                Intent launch = context.getPackageManager().getLaunchIntentForPackage(target);
                if (launch == null) throw new Rejected("target_has_no_launcher");
                String component = launch.getComponent().flattenToString();
                if (!component.matches("[A-Za-z0-9_.$/]+")) throw new Rejected("invalid_launcher_component");
                try (ParcelFileDescriptor fd = ui.executeShellCommand("am start --user 0 -n " + component);
                     FileInputStream input = new FileInputStream(fd.getFileDescriptor())) {
                    byte[] buffer = new byte[1024]; while (input.read(buffer) != -1) {}
                }
                delivered = true;
                if (!awaitForeground(8000)) throw new Rejected("launcher_foreground_timeout");
            } else if (!"observe".equals(action)) {
                JSONObject before = snapshot(false);
                String path = request.optString("node_path", "");
                AccessibilityNodeInfo selected = null;
                if (!path.isEmpty()) {
                    selected = nodeAtPath(activeRoot(), path);
                    if (selected == null || !selected.isVisibleToUser() || !selected.isEnabled() || !fingerprint(selected, path).equals(request.optString("node_fingerprint"))) throw new Rejected("stale_node_refresh_required");
                    if (!target.equals(text(selected.getPackageName())) && !before.optBoolean("permission_dialog")) throw new Rejected("node_outside_task_app");
                } else if (!"back".equals(action) && !"enter".equals(action) && !before.getString("fingerprint").equals(request.optString("snapshot_fingerprint"))) {
                    throw new Rejected("stale_screen_refresh_required");
                }
                perform(action, before, selected);
                delivered = true;
            }
            try { ui.waitForIdle(100, 700); } catch (Exception ignored) {}
            result = snapshot(request.optBoolean("screenshot", true));
            result.put("ok", true);
            result.put("action_delivered", delivered);
        } catch (Rejected error) {
            try { result.put("ok", false); result.put("error", error.getMessage()); } catch (Exception ignored) {}
        } catch (Exception error) {
            try { result.put("ok", false); result.put("error", "ui_automation_unavailable"); } catch (Exception ignored) {}
        } finally {
            try { result.put("action_delivered", delivered); } catch (Exception ignored) {}
            for (AccessibilityNodeInfo node : retained) { try { node.recycle(); } catch (Exception ignored) {} }
            try {
                JSONObject payload = new JSONObject();
                payload.put("nonce", nonce); payload.put("result", result);
                if (png != null) payload.put("png", Base64.encodeToString(png, Base64.NO_WRAP));
                if (jpeg != null) payload.put("jpeg", Base64.encodeToString(jpeg, Base64.NO_WRAP));
                System.out.println("baiz_payload=" + payload.toString());
            } catch (Exception ignored) {}

        }
    }

    private boolean awaitForeground(int milliseconds) {
        long deadline = SystemClock.uptimeMillis() + milliseconds;
        while (SystemClock.uptimeMillis() < deadline) {
            AccessibilityNodeInfo root = ui.getRootInActiveWindow();
            if (root != null) {
                boolean match = target.equals(text(root.getPackageName()));
                root.recycle();
                if (match) return true;
            }
            SystemClock.sleep(200);
        }
        return false;
    }

    private static boolean controlledBrowser(String name) {
        return "com.android.chrome".equals(name) || "com.chrome.beta".equals(name) || "com.chrome.dev".equals(name)
            || "com.chrome.canary".equals(name) || "com.android.browser".equals(name)
            || "org.mozilla.firefox".equals(name) || "com.sec.android.app.sbrowser".equals(name);
    }

    private static Context systemContext() throws Exception {
        Class<?> thread = Class.forName("android.app.ActivityThread");
        Object main = thread.getMethod("systemMain").invoke(null);
        return (Context)thread.getMethod("getSystemContext").invoke(main);
    }

    private AccessibilityNodeInfo activeRoot() throws Rejected {
        AccessibilityNodeInfo root = ui.getRootInActiveWindow();
        // A fresh on-demand automation connection can precede its first
        // accessibility window callback. Retry observation only, never actions.
        for (int i=0;root==null&&i<20;i++){SystemClock.sleep(50);root=ui.getRootInActiveWindow();}
        if (root == null) throw new Rejected("screen_locked_or_no_accessible_window");
        retained.add(root);
        String owner = text(root.getPackageName());
        if (target.equals(owner)) return root;
        // The keyboard may become the active accessibility window, while input
        // focus still belongs to the target. Observe/crop the focused app only.
        boolean keyboard=false;
        for(AccessibilityWindowInfo window:ui.getWindows()){if(window.getId()==root.getWindowId()&&window.getType()==AccessibilityWindowInfo.TYPE_INPUT_METHOD)keyboard=true;}
        if(keyboard){for(AccessibilityWindowInfo window:ui.getWindows()){
            if(window.getType()!=AccessibilityWindowInfo.TYPE_APPLICATION||!window.isFocused())continue;
            AccessibilityNodeInfo app=window.getRoot();if(app!=null){retained.add(app);if(target.equals(text(app.getPackageName())))return app;}
        }}
        boolean dialog = owner.equals("com.android.permissioncontroller") || owner.equals("com.google.android.permissioncontroller") || owner.equals("com.android.packageinstaller");
        if (dialog) {
            for (AccessibilityWindowInfo window : ui.getWindows()) {
                AccessibilityNodeInfo behind = window.getRoot();
                if (behind != null) {
                    retained.add(behind);
                    if (target.equals(text(behind.getPackageName()))) return root;
                }
            }
        }
        throw new Rejected("foreground_outside_task_app_use_launch");
    }

    private JSONObject snapshot(boolean screenshot) throws Exception {
        AccessibilityNodeInfo root = activeRoot();
        Rect bounds = new Rect(); root.getBoundsInScreen(bounds);
        DisplayMetrics metrics = new DisplayMetrics();
        Class<?> displays = Class.forName("android.hardware.display.DisplayManagerGlobal");
        Object manager = displays.getMethod("getInstance").invoke(null);
        Display display = (Display)displays.getMethod("getRealDisplay", int.class).invoke(manager, 0);
        display.getRealMetrics(metrics);
        // Window transitions can briefly expose a zero-sized root; re-observe
        // rather than reporting the already-delivered action as failed.
        for (int i = 0; (bounds.isEmpty() || !bounds.intersect(0, 0, metrics.widthPixels, metrics.heightPixels)) && i < 3; i++) {
            SystemClock.sleep(150);
            root = activeRoot(); root.getBoundsInScreen(bounds);
        }
        if (bounds.isEmpty() || !bounds.intersect(0, 0, metrics.widthPixels, metrics.heightPixels)) throw new Rejected("invalid_window_bounds");
        JSONArray nodes = new JSONArray(); walk(root, "0", bounds, nodes, 0);
        JSONObject result = new JSONObject();
        result.put("package", text(root.getPackageName())); result.put("target_package", target);
        result.put("permission_dialog", !target.equals(text(root.getPackageName())));
        result.put("bounds", rectangle(bounds)); result.put("display_width", metrics.widthPixels); result.put("display_height", metrics.heightPixels);
        result.put("nodes", nodes); result.put("truncated", nodes.length() >= 512);
        result.put("fingerprint", sha(bounds.toShortString() + "\n" + nodes.toString()));
        if (screenshot) {
            if ((long)metrics.widthPixels * metrics.heightPixels > 12000000L) {
                result.put("screenshot_error", "display_exceeds_capture_limit");
            } else {
                Bitmap full = ui.takeScreenshot();
                if (full == null) result.put("screenshot_error", "screenshot_blocked_or_secure_window");
                else {
                    Bitmap crop = Bitmap.createBitmap(full, bounds.left, bounds.top, bounds.width(), bounds.height());
                    float scale = Math.min(1f, 1280f / Math.max(crop.getWidth(), crop.getHeight()));
                    Bitmap image = scale < 1 ? Bitmap.createScaledBitmap(crop, Math.max(1, Math.round(crop.getWidth()*scale)), Math.max(1, Math.round(crop.getHeight()*scale)), true) : crop;
                    ByteArrayOutputStream encoded = new ByteArrayOutputStream();
                    image.compress(Bitmap.CompressFormat.PNG, 100, encoded); png = encoded.toByteArray();
                    if (png.length > 8*1024*1024) throw new Rejected("screenshot_exceeds_limit");
                    if (request.optBoolean("include_image", false)) {
                        encoded.reset(); image.compress(Bitmap.CompressFormat.JPEG, 70, encoded); jpeg = encoded.toByteArray();
                        if (jpeg.length > 2*1024*1024) throw new Rejected("screenshot_exceeds_limit");
                    }
                    result.put("image_width", image.getWidth()); result.put("image_height", image.getHeight()); result.put("image_scaled", scale < 1);
                    result.put("screenshot", "screen.png");
                    if (image != crop) image.recycle(); if (crop != full) crop.recycle(); full.recycle();
                }
            }
        }
        return result;
    }

    private void walk(AccessibilityNodeInfo node, String path, Rect root, JSONArray rows, int depth) throws Exception {
        if (depth > 32 || rows.length() >= 512) return;
        Rect bounds = new Rect(); node.getBoundsInScreen(bounds);
        if (node.isVisibleToUser() && bounds.intersects(root.left,root.top,root.right,root.bottom)) {
            JSONObject row = new JSONObject(); row.put("path", path); row.put("fingerprint", fingerprint(node,path));
            row.put("package", text(node.getPackageName())); row.put("class", text(node.getClassName()));
            row.put("resource_id", text(node.getViewIdResourceName())); row.put("text", text(node.getText()));
            row.put("description", text(node.getContentDescription())); row.put("password",node.isPassword());
            row.put("clickable",node.isClickable()); row.put("editable",node.isEditable()); row.put("scrollable",node.isScrollable()); row.put("enabled",node.isEnabled()); row.put("focused",node.isFocused());
            row.put("checkable",node.isCheckable()); row.put("checked",node.isChecked()); row.put("selected",node.isSelected()); row.put("long_clickable",node.isLongClickable());
            row.put("bounds", rectangle(bounds));
            row.put("center_x", normal(bounds.centerX(),root.left,root.width())); row.put("center_y",normal(bounds.centerY(),root.top,root.height()));
            rows.put(row);
        }
        for(int i=0;i<Math.min(node.getChildCount(),256)&&rows.length()<512;i++){
            AccessibilityNodeInfo child=node.getChild(i); if(child==null)continue;retained.add(child);
            walk(child,path+"/"+i,root,rows,depth+1);
        }
    }

    private AccessibilityNodeInfo nodeAtPath(AccessibilityNodeInfo root,String path){
        if(!path.matches("0(?:/[0-9]{1,3}){0,32}"))return null;
        AccessibilityNodeInfo node=root;String[] indices=path.split("/");
        for(int i=1;i<indices.length;i++){int index=Integer.parseInt(indices[i]);if(index>=node.getChildCount())return null;node=node.getChild(index);if(node==null)return null;retained.add(node);}
        return node;
    }

    private void perform(String action, JSONObject before, AccessibilityNodeInfo node) throws Exception {
        if("input".equals(action)){
            if(node==null||!node.isEditable()||!target.equals(text(node.getPackageName())))throw new Rejected("input_requires_target_editable_node");
            String value=request.optString("text","");if(value.length()>2048)throw new Rejected("input_too_long");
            if(request.optBoolean("append",false)){if(node.isPassword())throw new Rejected("password_append_not_supported");value=(node.getText()==null?"":node.getText().toString())+value;if(value.length()>2048)throw new Rejected("input_too_long");}
            Bundle arguments=new Bundle();arguments.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,value);
            if(!node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT,arguments))throw new Rejected("text_input_not_supported_by_control");
            return;
        }
        if("back".equals(action)){
            if(!ui.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK))throw new Rejected("back_not_delivered");return;
        }
        if("enter".equals(action)){
            AccessibilityNodeInfo focused=activeRoot().findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
            if(focused==null)throw new Rejected("input_focus_missing");retained.add(focused);
            if(!target.equals(text(focused.getPackageName()))||(node!=null&&!node.isFocused()))throw new Rejected("input_focus_changed_refresh_required");
            long now=SystemClock.uptimeMillis();
            KeyEvent down=new KeyEvent(now,now,KeyEvent.ACTION_DOWN,KeyEvent.KEYCODE_ENTER,0,0,KeyCharacterMap.VIRTUAL_KEYBOARD,0,KeyEvent.FLAG_FROM_SYSTEM,InputDevice.SOURCE_KEYBOARD);
            KeyEvent up=new KeyEvent(now,SystemClock.uptimeMillis(),KeyEvent.ACTION_UP,KeyEvent.KEYCODE_ENTER,0,0,KeyCharacterMap.VIRTUAL_KEYBOARD,0,KeyEvent.FLAG_FROM_SYSTEM,InputDevice.SOURCE_KEYBOARD);
            boolean accepted=ui.injectInputEvent(down,true);boolean released=ui.injectInputEvent(up,true);
            if(!accepted||!released)throw new Rejected("key_not_delivered");return;
        }
        if("scroll".equals(action)){
            if(node==null||!node.isScrollable())throw new Rejected("scroll_requires_scrollable_node");
            int id="backward".equals(request.optString("direction"))?AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD:AccessibilityNodeInfo.ACTION_SCROLL_FORWARD;
            if(!node.performAction(id))throw new Rejected("control_did_not_scroll");return;
        }
        JSONArray b=before.getJSONArray("bounds");Rect root=new Rect(b.getInt(0),b.getInt(1),b.getInt(2),b.getInt(3));
        if("tap".equals(action)||"long_press".equals(action)){
            Rect box=new Rect();if(node!=null)node.getBoundsInScreen(box);
            float x=node!=null?box.centerX():point(request.getInt("x"),root.left,root.width());
            float y=node!=null?box.centerY():point(request.getInt("y"),root.top,root.height());
            if(!root.contains((int)x,(int)y))throw new Rejected("point_outside_target_window");
            gesture(x,y,x,y,"long_press".equals(action)?700:60);return;
        }
        if("swipe".equals(action)){
            gesture(point(request.getInt("x"),root.left,root.width()),point(request.getInt("y"),root.top,root.height()),point(request.getInt("to_x"),root.left,root.width()),point(request.getInt("to_y"),root.top,root.height()),Math.max(100,Math.min(1200,request.optInt("duration_ms",400))));return;
        }
        throw new Rejected("unsupported_ui_action");
    }

    private void gesture(float x,float y,float tx,float ty,int duration)throws Rejected{
        long start=SystemClock.uptimeMillis();MotionEvent down=MotionEvent.obtain(start,start,MotionEvent.ACTION_DOWN,x,y,0);down.setSource(InputDevice.SOURCE_TOUCHSCREEN);
        if(!ui.injectInputEvent(down,true)){down.recycle();throw new Rejected("touch_not_delivered");}down.recycle();
        try{for(int i=1;i<=10;i++){SystemClock.sleep(duration/10);MotionEvent move=MotionEvent.obtain(start,SystemClock.uptimeMillis(),MotionEvent.ACTION_MOVE,x+(tx-x)*i/10,y+(ty-y)*i/10,0);move.setSource(InputDevice.SOURCE_TOUCHSCREEN);ui.injectInputEvent(move,true);move.recycle();}}
        finally{MotionEvent up=MotionEvent.obtain(start,SystemClock.uptimeMillis(),MotionEvent.ACTION_UP,tx,ty,0);up.setSource(InputDevice.SOURCE_TOUCHSCREEN);ui.injectInputEvent(up,true);up.recycle();}
    }
    private static JSONArray rectangle(Rect r){return new JSONArray().put(r.left).put(r.top).put(r.right).put(r.bottom);}
    private static int normal(int value,int base,int size){return Math.max(0,Math.min(1000,Math.round((value-base)*1000f/Math.max(1,size))));}
    private static float point(int value,int base,int size)throws Rejected{if(value<0||value>1000)throw new Rejected("normalized_coordinate_out_of_range");return base+(size-1)*value/1000f;}
    private static String text(CharSequence value){if(value==null)return "";String s=value.toString();return s.length()>256?s.substring(0,256):s;}
    private static String fingerprint(AccessibilityNodeInfo n,String path)throws Exception{Rect r=new Rect();n.getBoundsInScreen(r);return sha(path+"|"+text(n.getPackageName())+"|"+text(n.getViewIdResourceName())+"|"+text(n.getClassName())+"|"+(text(n.getText()))+"|"+text(n.getContentDescription())+"|"+r.toShortString()+"|"+n.isEnabled()+"|"+n.isChecked()+"|"+n.isSelected());}
    private static String sha(String s)throws Exception{byte[] bytes=MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));StringBuilder out=new StringBuilder();for(byte b:bytes)out.append(String.format("%02x",b&255));return out.toString();}
    private static final class Rejected extends Exception{Rejected(String message){super(message);}}
}
