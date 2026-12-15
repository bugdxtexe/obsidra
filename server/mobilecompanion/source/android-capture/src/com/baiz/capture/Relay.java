package com.baiz.capture;

import android.util.Base64;
import org.json.JSONObject;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;
import tech.httptoolkit.android.vpn.socket.SocketProtector;
import tech.httptoolkit.android.vpn.util.PacketUtil;

public final class Relay {
    public static volatile CaptureConfig config;
 public static volatile long lastAck = System.currentTimeMillis();
    public static final AtomicLong dropped = new AtomicLong(), packets = new AtomicLong();
    private static final EventDispatcher events = new EventDispatcher(128, 16, () -> dropped.incrementAndGet());

    public static void connect(SocketChannel channel, int ip, int port) throws java.io.IOException {
        CaptureConfig c = config;
        if (c == null) throw new java.io.IOException("Capture relay not configured");
        channel.configureBlocking(true);
        channel.socket().connect(new InetSocketAddress("127.0.0.1", c.port), 2000);
        String header = "BAIZ-TCP " + c.token + " " + PacketUtil.intToIPAddress(ip) + " " + port + "\n";
        ByteBuffer data = ByteBuffer.wrap(header.getBytes(StandardCharsets.US_ASCII));
        while (data.hasRemaining()) channel.write(data);
        channel.configureBlocking(false);
    }

    public static void event(JSONObject event) {
        final CaptureConfig c = config;
        if (c == null) return;
        events.execute(event.optString("kind"), () -> {
            try (Socket socket = new Socket()) {
                SocketProtector.getInstance().protect(socket);
                socket.connect(new InetSocketAddress("127.0.0.1", c.port), 2000);
                socket.setSoTimeout(2000);
                event.put("session", c.session); event.put("target", c.target);
                String encoded = Base64.encodeToString(event.toString().getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP | Base64.URL_SAFE | Base64.NO_PADDING);
                if (encoded.length() > 16384) { dropped.incrementAndGet(); return; }
                socket.getOutputStream().write(("BAIZ-EVENT " + c.token + " " + encoded + "\n").getBytes(StandardCharsets.US_ASCII));
                if (socket.getInputStream().read() != 'O') dropped.incrementAndGet(); else lastAck = System.currentTimeMillis();
            } catch (Exception error) { dropped.incrementAndGet(); }
        });
    }

    public static void status(String state) {
        try { event(new JSONObject().put("kind", "status").put("state", state).put("packets", packets.get()).put("dropped", dropped.get())); } catch (Exception ignored) { }
    }

    public static void packet(byte[] bytes, int size, String state, boolean outgoing) {
        packets.incrementAndGet();
        if (size < 20) return;
        try {
            int version = (bytes[0] & 0xf0) >> 4;
            JSONObject data = new JSONObject().put("kind", "packet").put("state", state).put("direction", outgoing ? "out" : "in").put("bytes", size);
            if (version == 4) {
                int header = (bytes[0] & 15) * 4;
                int offset = outgoing ? 16 : 12;
                String ip = (bytes[offset] & 255) + "." + (bytes[offset + 1] & 255) + "." + (bytes[offset + 2] & 255) + "." + (bytes[offset + 3] & 255);
                data.put("ip", ip).put("protocol", bytes[9] == 17 ? "UDP" : bytes[9] == 1 ? "ICMP" : "IP");
                if (size >= header + 4) data.put("port", ((bytes[header + (outgoing ? 2 : 0)] & 255) << 8) | (bytes[header + (outgoing ? 3 : 1)] & 255));
            } else data.put("protocol", "IPv6");
            data.put("body_base64", Base64.encodeToString(Arrays.copyOf(bytes, Math.min(size, 4096)), Base64.NO_WRAP));
            event(data);
        } catch (Exception ignored) { dropped.incrementAndGet(); }
    }
}
