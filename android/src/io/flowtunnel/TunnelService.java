package io.flowtunnel;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

public final class TunnelService extends Service {
    private static final String CHANNEL = "tunnel";
    private static final String STOP = "io.flowtunnel.STOP";
    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    static volatile String active;
    static volatile String status = "已关闭";
    static volatile boolean ready;
    static Runnable changed;
    static Runnable trafficChanged;
    static Traffic traffic;

    private static Profile pendingConfig;
    private static volatile Process shell;
    private static volatile boolean stopping;

    static void start(Context context, String name, Profile profile) {
        if (active != null)
            return;
        active = name;
        stopping = false;
        pendingConfig = profile;
        update(profile.root ? "正在申请 Root 权限" : "正在启动本地转发");
        try {
            context.startForegroundService(new Intent(context, TunnelService.class));
        } catch (RuntimeException e) {
            pendingConfig = null;
            active = null;
            update("无法启动前台服务，请检查系统权限");
        }
    }

    static void stop(Context context) {
        if (active == null || stopping)
            return;
        stopping = true;
        ready = false;
        update("正在关闭");
        closeInput(shell);
    }

    private static void closeInput(Process process) {
        if (process == null)
            return;
        try {
            process.getOutputStream().close();
        } catch (IOException ignored) {
            // The shell may have exited before the request.
        }
    }

    private static void update(String message) {
        status = message;
        if (changed != null)
            changed.run();
    }

    @Override public IBinder onBind(Intent intent) {
        return null;
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (STOP.equals(intent.getAction()))
            stop(this);
        if (pendingConfig == null) {
            if (active == null)
                stopSelf();
            return START_NOT_STICKY;
        }
        Profile config = pendingConfig;
        pendingConfig = null;
        getSystemService(NotificationManager.class).createNotificationChannel(
            new NotificationChannel(CHANNEL, "隧道状态", NotificationManager.IMPORTANCE_LOW));
        showNotification();
        new Thread(() -> {
            String result = runClient(config);
            MAIN.post(() -> {
                shell = null;
                traffic = null;
                active = null;
                ready = false;
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelf();
                update(stopping ? "已关闭" : result);
            });
        }, "FlowTunnel").start();
        return START_NOT_STICKY;
    }

    private void showNotification() {
        PendingIntent open = PendingIntent.getActivity(this, 0,
            new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE);
        PendingIntent disconnect = PendingIntent.getService(this, 0,
            new Intent(this, TunnelService.class).setAction(STOP), PendingIntent.FLAG_IMMUTABLE);
        startForeground(1, new Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentTitle(active).setContentText(status).setContentIntent(open)
            .setOngoing(true).setOnlyAlertOnce(true)
            .addAction(new Notification.Action.Builder(null, "断开", disconnect).build())
            .build());
    }

    private String runClient(Profile config) {
        File binary = new File(getApplicationInfo().nativeLibraryDir, "libflowtunnel.so");
        String command = "[ \"$(id -u)\" = 0 ] || exit 1; echo FT_ROOT; exec '" + binary + "' run - --debug";
        String failure = config.root ? "未获得 Root 权限" : "无法启动本地转发，请检查端口是否可用";
        try {
            if (stopping)
                return "已关闭";
            ProcessBuilder builder = config.root ? new ProcessBuilder("su", "-c", command)
                    : new ProcessBuilder(binary.getPath(), "forward", "-", config.localPort, config.targetPort, "--debug");
            Process process = builder.redirectErrorStream(true).start();
            shell = process;
            if (stopping)
                closeInput(process);
            else if (!config.root)
                config.send(process.getOutputStream());
            try (BufferedReader output = new BufferedReader(new InputStreamReader(
                    process.getInputStream(), StandardCharsets.UTF_8))) {
                Traffic previous = null;
                String line;
                while ((line = output.readLine()) != null) {
                    if (config.root && line.equals("FT_ROOT") && !stopping) {
                        failure = "无法启动客户端，请检查设备架构与 Root 权限";
                        config.send(process.getOutputStream());
                    } else if (line.startsWith("client ready address=")) {
                        failure = "客户端意外退出";
                        MAIN.post(() -> {
                            if (!stopping) {
                                ready = true;
                                update(config.root ? "运行中" : "本地转发中");
                                showNotification();
                            }
                        });
                    } else if (line.startsWith("FT_STATS ") && !stopping) {
                        try {
                            Traffic next = new Traffic(line.substring("FT_STATS ".length()), previous);
                            previous = next;
                            MAIN.post(() -> {
                                if (stopping) return;
                                traffic = next;
                                if (trafficChanged != null) trafficChanged.run();
                            });
                        } catch (org.json.JSONException ignored) {
                            // Ignore a damaged telemetry sample without interrupting user traffic.
                        }
                    } else if (line.startsWith("fatal: ")) {
                        if (config.root) failure = "启动失败，请检查配置、TUN、NFQUEUE 和路由占用";
                    }
                }
            }
            process.waitFor();
            return failure;
        } catch (IOException e) {
            return shell == null && config.root ? "无法执行 su，请检查 Root 环境" : "客户端通信失败";
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return "客户端服务中断";
        } finally {
            closeInput(shell);
        }
    }

    @Override public void onDestroy() {
        stop(this);
        super.onDestroy();
    }
}
