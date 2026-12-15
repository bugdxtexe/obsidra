package com.baiz.capture;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.DatagramSocket;
import java.nio.ByteBuffer;
import tech.httptoolkit.android.vpn.ClientPacketWriter;
import tech.httptoolkit.android.vpn.SessionHandler;
import tech.httptoolkit.android.vpn.SessionManager;
import tech.httptoolkit.android.vpn.socket.IProtectSocket;
import tech.httptoolkit.android.vpn.socket.SocketNIODataService;
import tech.httptoolkit.android.vpn.socket.SocketProtector;

public final class CaptureService extends VpnService implements IProtectSocket {
    private volatile boolean running, stopping;
    private ParcelFileDescriptor tun;
    private Thread reader, nioThread, writerThread, heartbeat;
    private SocketNIODataService nio;
    private ClientPacketWriter writer;
    private SessionManager manager;
 private final java.util.Set<String> dnsServers = new java.util.HashSet<>();
    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent == null || "stop".equals(intent.getAction())) { stopCapture(); return START_NOT_STICKY; }
        if (running || stopping) return START_NOT_STICKY;
        try {
            CaptureConfig c = new CaptureConfig(intent.getStringExtra("config"));
            SocketProtector.getInstance().setProtector(this); Relay.config = c; Relay.lastAck = System.currentTimeMillis(); Relay.packets.set(0); Relay.dropped.set(0);
            NotificationManager notifications = (NotificationManager)getSystemService(NOTIFICATION_SERVICE);
            notifications.createNotificationChannel(new NotificationChannel("capture", "任务流量采集", NotificationManager.IMPORTANCE_LOW));
            PendingIntent status = PendingIntent.getActivity(this, 0, new Intent(this, StatusActivity.class), PendingIntent.FLAG_IMMUTABLE);
            startForeground(1, new Notification.Builder(this, "capture").setSmallIcon(android.R.drawable.stat_notify_sync).setContentTitle("Baiz：正在采集测试 App").setContentText(c.target).setContentIntent(status).build());
            Builder builder = new Builder().setSession("Baiz · " + c.target).addAddress("10.77.0.2", 32).addRoute("0.0.0.0", 0).addAllowedApplication(c.target).setMtu(1500).setBlocking(false);
            ConnectivityManager connectivity = (ConnectivityManager)getSystemService(CONNECTIVITY_SERVICE);
            LinkProperties properties = connectivity.getLinkProperties(connectivity.getActiveNetwork());
            if (properties != null) for (InetAddress dns : properties.getDnsServers()) if (dns instanceof java.net.Inet4Address) { builder.addDnsServer(dns); dnsServers.add(dns.getHostAddress()); }
            // IPv6 is routed to this VPN and explicitly reported as unsupported,
            // rather than silently bypassing audit on IPv6-capable devices.
            builder.addAddress("fd77::2", 128).addRoute("::", 0);
            tun = builder.establish(); if (tun == null) throw new IllegalStateException("VPN not established");
            writer = new ClientPacketWriter(new FileOutputStream(tun.getFileDescriptor()));
            nio = new SocketNIODataService(writer); manager = new SessionManager();
            SessionHandler handler = new SessionHandler(manager, nio, writer);
            nioThread = new Thread(nio, "Baiz sockets"); writerThread = new Thread(writer, "Baiz TUN writer");
            running = true; nioThread.start(); writerThread.start();
            reader = new Thread(() -> readPackets(handler, c), "Baiz TUN reader"); reader.start();
            heartbeat = new Thread(() -> { while(running) { if (!reader.isAlive() || !nioThread.isAlive() || !writerThread.isAlive()) { Relay.status("failed"); stopCapture(); break; } if (System.currentTimeMillis() - Relay.lastAck > 15000) { stopCapture(); break; } Relay.status("ready"); try { Thread.sleep(3000); } catch(InterruptedException ignored) { } } }, "Baiz status"); heartbeat.start();
        } catch (Exception error) { Relay.status("failed"); stopCapture(); }
        return START_NOT_STICKY;
    }
    private void readPackets(SessionHandler handler, CaptureConfig c) {
        try (FileInputStream input = new FileInputStream(tun.getFileDescriptor())) {
            byte[] packet = new byte[65536];
            android.system.StructPollfd poll = new android.system.StructPollfd(); poll.fd = tun.getFileDescriptor(); poll.events = (short)android.system.OsConstants.POLLIN;
            while(running) {
                if (android.system.Os.poll(new android.system.StructPollfd[]{poll}, 500) == 0) continue;
                if (!running) break;
                if ((poll.revents & (android.system.OsConstants.POLLERR | android.system.OsConstants.POLLHUP | android.system.OsConstants.POLLNVAL)) != 0) { stopCapture(); break; }
                int length = input.read(packet); if(length < 0) { stopCapture(); break; } if(length < 20) continue;
                int version = (packet[0] & 0xf0) >> 4;
                if(version != 4) { Relay.packet(packet, length, "unsupported_ipv6", true); continue; }
                int header = (packet[0] & 15) * 4;
                if(header < 20 || header > length || ((packet[6] & 0x3f) != 0) || packet[7] != 0) { Relay.packet(packet, length, "unsupported_fragment", true); continue; }
                int protocol = packet[9] & 255;
                if(protocol == 17) {
                    int port = length >= header + 4 ? ((packet[header+2] & 255)<<8) | (packet[header+3] & 255) : 0;
                    String destination = (packet[16]&255)+"."+(packet[17]&255)+"."+(packet[18]&255)+"."+(packet[19]&255);
                    boolean allowed = c.network && port==53 && dnsServers.contains(destination);
                    Relay.packet(packet, length, allowed ? "dns_metadata" : "blocked_udp", true);
                    if(!allowed) continue;
                } else if(protocol != 6) { Relay.packet(packet, length, "unsupported_protocol", true); continue; }
                if (protocol == 6) Relay.packet(packet, length, "tcp_packet", true);
                try { handler.handlePacket(ByteBuffer.wrap(packet,0,length)); } catch(Exception ignored) { Relay.dropped.incrementAndGet(); }
            }
        } catch(Exception ignored) { if(running) { Relay.status("failed"); stopCapture(); } }
    }
    private void stopCapture() { shutdownCapture(); stopSelf(); }
    private void shutdownCapture() {
        Thread[] threads;
        synchronized(this) {
            if (stopping) return;
            stopping = true; running = false;
            try { if(tun != null) tun.close(); } catch(Exception ignored) { } finally { tun = null; }
            try { if(nio != null) nio.shutdown(); } catch(Exception ignored) { }
            if(writer != null) writer.shutdown(); if(manager != null) manager.closeAll();
            threads = new Thread[]{reader,nioThread,writerThread,heartbeat};
            for(Thread thread : threads) if(thread != null && thread != Thread.currentThread()) thread.interrupt();
        }
        for(Thread thread : threads) if(thread != null && thread != Thread.currentThread()) try { thread.join(1000); } catch(InterruptedException ignored) { Thread.currentThread().interrupt(); }
        synchronized(this) { Relay.status("stopped"); Relay.config = null; stopForeground(true); stopping = false; }
    }
    @Override public void onRevoke() { stopCapture(); }
    @Override public void onDestroy() { shutdownCapture(); super.onDestroy(); }
}
