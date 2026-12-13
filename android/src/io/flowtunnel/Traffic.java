package io.flowtunnel;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.util.Locale;
import java.util.TreeMap;

final class Traffic {
    final long elapsed;
    final Counters total;
    final TreeMap<Long, Connection> connections = new TreeMap<>();

    Traffic(String json, Traffic previous) throws JSONException {
        JSONObject snapshot = new JSONObject(json);
        elapsed = snapshot.getLong("elapsed_ms");
        if (previous != null && previous.elapsed >= elapsed) previous = null;
        long interval = elapsed - (previous == null ? 0 : previous.elapsed);
        total = new Counters(snapshot, previous == null ? null : previous.total, interval);
        JSONArray entries = snapshot.getJSONArray("connections");
        for (int i = 0; i < entries.length(); i++) {
            JSONObject entry = entries.getJSONObject(i);
            long id = entry.getLong("id");
            Connection last = previous == null ? null : previous.connections.get(id);
            connections.put(id, new Connection(id, entry, last, interval));
        }
    }

    static final class Connection {
        final long id;
        final String route, transport;
        final Counters counters;

        Connection(long id, JSONObject entry, Connection previous, long interval) throws JSONException {
            this.id = id;
            route = entry.getString("source") + "  →  " + entry.getString("target");
            String mode = entry.getString("transport");
            switch (mode) {
                case "tcp": transport = "TCP"; break;
                case "udp-over-tcp": transport = "UDP over TCP"; break;
                case "fake-tcp": transport = "Fake TCP"; break;
                default: transport = mode;
            }
            counters = new Counters(entry, previous == null ? null : previous.counters, interval);
        }
    }

    static final class Counters {
        final long up, down;
        final double upRate, downRate;

        Counters(JSONObject entry, Counters last, long interval) throws JSONException {
            up = entry.getLong("up");
            down = entry.getLong("down");
            upRate = rate(up, last == null ? 0 : last.up, interval);
            downRate = rate(down, last == null ? 0 : last.down, interval);
        }

        private static double rate(long now, long before, long interval) {
            return interval > 0 ? Math.max(0, now - before) * 1000.0 / interval : 0;
        }

        String rates() {
            return "↑ " + bytes(upRate) + "/s     ↓ " + bytes(downRate) + "/s";
        }

        String totals() {
            return "↑ " + bytes(up) + "     ↓ " + bytes(down);
        }

        private static String bytes(double n) {
            if (n < 1024) return Math.round(n) + " B";
            if (n < 1048576) return String.format(Locale.ROOT, "%.1f KiB", n / 1024);
            if (n < 1073741824) return String.format(Locale.ROOT, "%.1f MiB", n / 1048576);
            return String.format(Locale.ROOT, "%.2f GiB", n / 1073741824);
        }
    }
}
