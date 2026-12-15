package com.baiz.capture;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

// Packet telemetry may be dropped under load. Session heartbeats and TLS
// challenge replies must not compete for that queue or its blocked socket.
final class EventDispatcher {
    private final ThreadPoolExecutor packets;
    private final ThreadPoolExecutor control;

    EventDispatcher(int packetCapacity, int controlCapacity, Runnable dropped) {
        packets = executor("Baiz packet events", packetCapacity, dropped);
        control = executor("Baiz control events", controlCapacity, dropped);
    }

    private static ThreadPoolExecutor executor(String name, int capacity, Runnable dropped) {
        return new ThreadPoolExecutor(1, 1, 10, TimeUnit.SECONDS,
            new ArrayBlockingQueue<Runnable>(capacity), runnable -> {
                Thread thread = new Thread(runnable, name);
                thread.setDaemon(true);
                return thread;
            }, (runnable, executor) -> dropped.run());
    }

    void execute(String kind, Runnable event) {
        (("status".equals(kind) || "tls_check".equals(kind)) ? control : packets).execute(event);
    }

    void shutdown() {
        packets.shutdownNow();
        control.shutdownNow();
    }
}
