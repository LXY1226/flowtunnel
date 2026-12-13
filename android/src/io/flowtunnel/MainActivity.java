package io.flowtunnel;

import android.app.*;
import android.content.*;
import android.content.res.ColorStateList;
import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.os.*;
import android.text.InputType;
import android.util.*;
import android.view.*;
import android.widget.*;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import org.json.JSONObject;
import static android.view.ViewGroup.LayoutParams.*;

public class MainActivity extends Activity {
    private static final int INK = 0xff182132, MUTED = 0xff596576, RED = 0xffad2036,
            GREEN = 0xff087857, BG = 0xfff4f5f7, WHITE = Color.WHITE;
    private Profiles profiles;
    private String selected;
    private LinearLayout page;
    private boolean connections;
    private Thread ping;
    private String pingResult;
    private static final String LOCAL_NOTE = "本机其他应用也可访问此端口。请仅映射可信服务。";

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private GradientDrawable shape(int color, int radius) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(radius));
        return d;
    }

    private LinearLayout box(ViewGroup parent, boolean row, int padding) {
        LinearLayout b = new LinearLayout(this);
        b.setOrientation(row ? LinearLayout.HORIZONTAL : LinearLayout.VERTICAL);
        b.setGravity(Gravity.CENTER_VERTICAL);
        b.setPadding(dp(padding), dp(padding), dp(padding), dp(padding));
        parent.addView(b, MATCH_PARENT, WRAP_CONTENT);
        return b;
    }

    private TextView label(LinearLayout parent, String value, int size, int color, boolean bold) {
        TextView v = new TextView(this);
        v.setText(value);
        v.setTextColor(color);
        v.setTextSize(size);
        v.setGravity(Gravity.CENTER_VERTICAL);
        if (bold) v.setTypeface(Typeface.create("sans-serif-medium", 0));
        parent.addView(v);
        return v;
    }

    private void expand(View v) {
        v.setLayoutParams(new LinearLayout.LayoutParams(0, WRAP_CONTENT, 1));
    }

    private TextView action(LinearLayout parent, String title, Runnable run) {
        TextView v = label(parent, title, 16, RED, true);
        v.setGravity(Gravity.CENTER);
        v.setMinHeight(dp(48));
        v.setMinWidth(dp(54));
        v.setBackgroundResource(android.R.drawable.list_selector_background);
        v.setOnClickListener(x -> run.run());
        return v;
    }

    private void toast(String value) {
        Toast.makeText(this, value, Toast.LENGTH_SHORT).show();
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().setStatusBarColor(WHITE);
        getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR);
        try {
            profiles = new Profiles(this);
            if (state != null) {
                selected = state.getString("name");
                connections = state.getBoolean("connections");
            }
        } catch (Exception e) {
            new AlertDialog.Builder(this).setMessage("无法打开 Android 密钥库，请解锁设备后重试。")
                    .setOnDismissListener(d -> finish()).setPositiveButton("关闭", null).show();
        }
    }

    @Override protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putString("name", selected);
        out.putBoolean("connections", connections);
    }

    @Override public void onResume() {
        super.onResume();
        TunnelService.changed = this::render;
        render();
    }

    @Override public void onPause() {
        TunnelService.changed = null;
        TunnelService.trafficChanged = null;
        super.onPause();
    }

    @Override protected void onStop() {
        cancelPing();
        super.onStop();
    }

    private void cancelPing() {
        if (ping != null) ping.interrupt();
        ping = null;
        pingResult = null;
    }

    @Override public void onBackPressed() {
        if (connections) {
            connections = false;
            render();
        } else if (selected == null) super.onBackPressed();
        else {
            cancelPing();
            selected = null;
            render();
        }
    }

    private void render() {
        if (profiles == null) return;
        TunnelService.trafficChanged = null;
        if (selected == null || !selected.equals(TunnelService.active) || !TunnelService.ready)
            connections = false;
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(BG);
        if (Build.VERSION.SDK_INT >= 35) {
            root.setOnApplyWindowInsetsListener((v, insets) -> {
                Insets i = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                v.setPadding(i.left, i.top, i.right, i.bottom);
                return insets;
            });
        }
        LinearLayout body = box(root, false, 0);
        body.setLayoutParams(new FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT));
        body.setGravity(Gravity.TOP);
        LinearLayout bar = box(body, true, 8);
        bar.setBackgroundColor(WHITE);
        if (selected != null) action(bar, "←", this::onBackPressed).setContentDescription("返回");
        TextView title = label(bar, selected == null ? "FlowTunnel" : "隧道详情", 22, INK, true);
        title.setPadding(dp(10), 0, 0, 0);
        title.setMinHeight(dp(48));
        expand(title);
        if (connections) {
            title.setText("当前连接");
            page = null;
            new ConnectionList(body, bar, title);
            setContentView(root);
            return;
        }
        ScrollView scroll = new ScrollView(this);
        body.addView(scroll, MATCH_PARENT, MATCH_PARENT);
        page = box(scroll, false, 16);
        page.setPadding(dp(16), dp(8), dp(16), dp(100));
        if (TunnelService.active == null && !"已关闭".equals(TunnelService.status))
            label(page, TunnelService.status, 15, RED, false);
        if (selected == null) {
            section("隧道   ·   " + profiles.names().size());
            for (String name : profiles.names()) tunnel(name);
            if (profiles.names().isEmpty()) {
                LinearLayout empty = box(page, false, 24);
                empty.setGravity(Gravity.CENTER);
                empty.setBackground(shape(WHITE, 16));
                label(empty, "尚未添加隧道", 20, INK, true);
                label(empty, "准备好服务端地址和共享密钥后，点击 + 添加。", 15, MUTED, false)
                        .setPadding(0, dp(12), 0, dp(8));
            }
            TextView add = new TextView(this);
            add.setText("＋");
            add.setContentDescription("添加隧道");
            add.setGravity(Gravity.CENTER);
            add.setTextColor(WHITE);
            add.setTextSize(30);
            add.setElevation(dp(5));
            add.setBackground(shape(RED, 30));
            FrameLayout.LayoutParams params = new FrameLayout.LayoutParams(dp(60), dp(60), Gravity.END | Gravity.BOTTOM);
            params.setMargins(0, 0, dp(22), dp(22));
            root.addView(add, params);
            add.setOnClickListener(v -> edit(null));
        } else {
            tunnel(selected);
            if (!selected.equals(TunnelService.active)) action(bar, "编辑", () -> edit(selected));
            else if (TunnelService.ready) action(bar, "连接", () -> {
                cancelPing();
                connections = true;
                render();
            });
            try {
                Profile p = profiles.load(selected);
                section("连接诊断");
                LinearLayout diagnostic = card();
                LinearLayout row = box(diagnostic, true, 0);
                expand(label(row, "UDP over TCP", 17, INK, true));
                action(row, ping == null ? "Ping" : "探测中…", () -> startPing(p)).setEnabled(ping == null);
                if (pingResult != null)
                    label(diagnostic, pingResult, 16, INK, true).setPadding(0, dp(4), 0, dp(8));
                label(diagnostic, "独立探测服务端，MTU 取自系统 TCP 路径。"
                        + (p.root ? "此结果不代表 Fake TCP 路径。" : ""), 14, MUTED, false);
                section(p.root ? "透明隧道 · Root" : "端口转发 · 免 Root");
                LinearLayout addresses = card();
                if (p.root) {
                    address(addresses, "服务端虚拟 IP", p.virtualIp);
                    address(addresses, "本机 TUN 地址", p.tunAddress);
                } else {
                    address(addresses, "本机访问地址", "127.0.0.1:" + p.localPort);
                    address(addresses, "服务端目标地址", "127.0.0.1:" + p.targetPort);
                }
                address(addresses, "服务端端点", p.endpoint);
                label(addresses, p.root ? "TCP 直连 · UDP 经 Fake TCP" : "TCP 直连 · UDP over TCP",
                        16, INK, true).setPadding(0, dp(12), 0, dp(8));
                label(addresses, p.root ? "仅路由 " + p.virtualIp + "/32\nUDP 路径周期  " + p.lifetime + " 秒"
                        : LOCAL_NOTE, 14, MUTED, false);
            } catch (Exception e) {
                label(page, "无法解密配置，请检查设备密钥库。", 15, RED, true);
            }
            if (!selected.equals(TunnelService.active)) action(page, "删除隧道", this::confirmDelete);
        }
        setContentView(root);
    }

    private final class ConnectionList extends BaseAdapter implements SearchView.OnQueryTextListener {
        private final ArrayList<Traffic.Connection> rows = new ArrayList<>();
        private final TextView title, rates, totals, empty;
        private String query = "";

        ConnectionList(LinearLayout body, LinearLayout bar, TextView title) {
            this.title = title;
            SearchView search = new SearchView(MainActivity.this);
            search.setQueryHint("地址、端口或协议");
            search.setOnQueryTextListener(this);
            search.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
            search.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
            search.setMaxWidth(getResources().getDisplayMetrics().widthPixels - dp(80));
            search.setOnSearchClickListener(v -> title.setVisibility(View.GONE));
            search.setOnCloseListener(() -> {
                title.setVisibility(View.VISIBLE);
                return false;
            });
            bar.addView(search, WRAP_CONTENT, WRAP_CONTENT);
            LinearLayout summary = box(body, false, 16);
            rates = label(summary, "", 18, INK, true);
            totals = label(summary, "", 14, MUTED, false);
            totals.setPadding(0, dp(5), 0, 0);
            empty = label(body, "", 16, MUTED, false);
            empty.setGravity(Gravity.CENTER);
            empty.setPadding(0, dp(28), 0, 0);
            ListView list = new ListView(MainActivity.this);
            list.setAdapter(this);
            list.setEmptyView(empty);
            list.setDivider(null);
            list.setDividerHeight(dp(6));
            list.setPadding(dp(12), 0, dp(12), dp(16));
            list.setClipToPadding(false);
            body.addView(list, MATCH_PARENT, MATCH_PARENT);
            TunnelService.trafficChanged = this::refresh;
            refresh();
        }

        private void refresh() {
            Traffic traffic = TunnelService.traffic;
            if (traffic == null) {
                empty.setText("正在等待流量统计…");
                return;
            }
            title.setText("当前连接 · " + traffic.connections.size());
            rates.setText(traffic.total.rates());
            totals.setText("本次累计   " + traffic.total.totals());
            rows.clear();
            for (Traffic.Connection item : traffic.connections.values()) {
                if (query.isEmpty() || item.route.contains(query)
                        || item.transport.toLowerCase(Locale.ROOT).contains(query)) rows.add(item);
            }
            empty.setText(query.isEmpty() ? "暂无活动连接" : "没有匹配的连接");
            notifyDataSetChanged();
        }

        @Override public boolean onQueryTextSubmit(String text) { return false; }

        @Override public boolean onQueryTextChange(String text) {
            query = text.trim().toLowerCase(Locale.ROOT);
            refresh();
            return true;
        }

        @Override public int getCount() { return rows.size(); }
        @Override public Traffic.Connection getItem(int position) { return rows.get(position); }
        @Override public long getItemId(int position) { return getItem(position).id; }
        @Override public boolean hasStableIds() { return true; }
        @Override public boolean isEnabled(int position) { return false; }
        @Override public boolean areAllItemsEnabled() { return false; }

        @Override public View getView(int position, View recycled, ViewGroup parent) {
            LinearLayout row = (LinearLayout) recycled;
            if (row == null) {
                row = new LinearLayout(MainActivity.this);
                row.setOrientation(LinearLayout.VERTICAL);
                row.setPadding(dp(16), dp(12), dp(16), dp(12));
                row.setBackground(shape(WHITE, 14));
                label(row, "", 15, INK, true);
                label(row, "", 14, GREEN, true).setPadding(0, dp(6), 0, dp(4));
                label(row, "", 14, MUTED, false);
            }
            Traffic.Connection item = getItem(position);
            ((TextView) row.getChildAt(0)).setText(item.route);
            ((TextView) row.getChildAt(1)).setText(item.transport + "   " + item.counters.rates());
            ((TextView) row.getChildAt(2)).setText("累计   " + item.counters.totals());
            return row;
        }
    }

    private void startPing(Profile profile) {
        pingResult = null;
        String binary = new File(getApplicationInfo().nativeLibraryDir, "libflowtunnel.so").getPath();
        ping = new Thread(() -> {
            Thread task = Thread.currentThread();
            String result = probe(binary, profile);
            runOnUiThread(() -> {
                if (ping != task) return;
                ping = null;
                pingResult = result;
                render();
            });
        }, "FlowTunnel-Ping");
        ping.start();
        render();
    }

    private static String probe(String binary, Profile profile) {
        java.lang.Process process = null;
        try {
            process = new ProcessBuilder(binary, "ping", "-").start();
            profile.send(process.getOutputStream());
            process.getOutputStream().close();
            if (!process.waitFor(12, TimeUnit.SECONDS)) return "探测超时";
            if (process.exitValue() != 0) return "探测失败，请检查网络、服务端版本和密钥";
            try (BufferedReader out = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
                JSONObject reply = new JSONObject(out.readLine());
                if (!"udp-over-tcp".equals(reply.getString("transport"))) return "无法识别探测路径";
                String mtu = reply.isNull("mtu") ? "未知" : reply.getInt("mtu") + " 字节";
                return String.format(Locale.ROOT, "RTT  %.2f ms    ·    MTU  %s", reply.getDouble("rtt_ms"), mtu);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return "探测已取消";
        } catch (Exception e) {
            return "探测失败，无法读取结果";
        } finally {
            if (process != null && process.isAlive()) process.destroyForcibly();
        }
    }

    private void section(String title) {
        label(page, title, 14, MUTED, true).setPadding(dp(4), dp(16), 0, dp(10));
    }

    private LinearLayout card() {
        LinearLayout card = box(page, false, 16);
        card.setBackground(shape(WHITE, 16));
        return card;
    }

    private void address(LinearLayout group, String title, String value) {
        LinearLayout row = box(group, true, 0);
        LinearLayout content = box(row, false, 0);
        expand(content);
        content.setPadding(0, dp(9), 0, dp(9));
        label(content, title, 13, MUTED, false);
        label(content, value, 17, INK, true).setTypeface(Typeface.MONOSPACE);
        action(row, "复制", () -> {
            getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText(title, value));
            if (Build.VERSION.SDK_INT < 33) toast("已复制" + title);
        }).setContentDescription("复制" + title);
    }

    private void tunnel(String name) {
        boolean active = name.equals(TunnelService.active);
        LinearLayout row = box(page, true, 16);
        row.setBackground(shape(WHITE, 16));
        ((LinearLayout.LayoutParams) row.getLayoutParams()).bottomMargin = dp(6);
        if (selected == null) row.setOnClickListener(v -> { selected = name; render(); });
        LinearLayout group = box(row, false, 0);
        expand(group);
        label(group, name, selected == null ? 18 : 23, INK, true);
        label(group, "●  " + (active ? TunnelService.status : "已关闭"), 14,
                active && TunnelService.ready ? GREEN : MUTED, false).setPadding(0, dp(5), 0, 0);
        Switch toggle = new Switch(this);
        toggle.setContentDescription("切换 " + name);
        toggle.setMinHeight(dp(48));
        toggle.setChecked(active);
        toggle.setEnabled(active || TunnelService.active == null);
        if (active) toggle.setThumbTintList(ColorStateList.valueOf(GREEN));
        row.addView(toggle);
        toggle.setOnClickListener(v -> {
            if (active) TunnelService.stop(this);
            else try {
                if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != 0)
                    requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1);
                TunnelService.start(this, name, profiles.load(name));
            } catch (Exception e) {
                toggle.setChecked(false);
                toast("启动失败，请检查密钥库和服务权限");
            }
        });
    }

    private void confirmDelete() {
        new AlertDialog.Builder(this).setTitle("删除 “" + selected + "”？")
                .setMessage("将同时删除保存在此设备上的共享密钥。")
                .setNegativeButton("取消", null).setPositiveButton("删除", (d, w) -> {
                    profiles.remove(selected);
                    onBackPressed();
                }).show();
    }

    private static boolean unicast(String ip) {
        if (!Patterns.IP_ADDRESS.matcher(ip).matches() || ip.indexOf(':') >= 0) return false;
        for (String octet : ip.split("[.]"))
            if (octet.length() > 1 && octet.startsWith("0")) return false;
        int first = Integer.parseInt(ip.substring(0, ip.indexOf('.')));
        return first > 0 && first != 127 && first < 224;
    }

    private static boolean validPort(String text) {
        return text.matches("[1-9][0-9]{0,4}") && Integer.parseInt(text) <= 65535;
    }

    private EditText field(LinearLayout parent, String title, String value, int type) {
        label(parent, title, 13, MUTED, true);
        EditText input = new EditText(this);
        input.setSingleLine();
        input.setInputType(type);
        input.setText(value);
        input.setTextSize(16);
        input.setMinHeight(dp(48));
        parent.addView(input, MATCH_PARENT, WRAP_CONTENT);
        return input;
    }

    private void edit(String existing) {
        Profile p;
        try {
            p = existing == null ? new Profile("", "", false, "", "", "", "18080", "8080")
                    : profiles.load(existing);
        } catch (Exception e) {
            toast("无法解密配置");
            return;
        }
        ScrollView scroll = new ScrollView(this);
        LinearLayout form = box(scroll, false, 20);
        int text = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
        int number = InputType.TYPE_CLASS_NUMBER;
        EditText title = field(form, "隧道名称", existing, text);
        title.setEnabled(existing == null);
        EditText endpoint = field(form, "服务端端点", p.endpoint, text);
        endpoint.setHint("host.example.com:31828");
        EditText secret = field(form, "共享密钥", p.key,
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        secret.setHint("32 字节 Base64 密钥");
        secret.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        Switch mode = new Switch(this);
        mode.setText("Root 透明隧道");
        mode.setTextColor(INK);
        mode.setMinHeight(dp(48));
        mode.setChecked(p.root);
        form.addView(mode, MATCH_PARENT, WRAP_CONTENT);
        LinearLayout forward = box(form, false, 0);
        label(forward, "免 Root · TCP 和 UDP over TCP", 15, INK, true);
        label(forward, LOCAL_NOTE, 14, MUTED, false).setPadding(0, dp(4), 0, dp(12));
        EditText local = field(forward, "本机监听端口（127.0.0.1）", p.localPort, number);
        EditText target = field(forward, "服务端目标端口", p.targetPort, number);
        LinearLayout root = box(form, false, 0);
        EditText virtual = field(root, "服务端虚拟 IP", p.virtualIp, text);
        EditText tun = field(root, "本机 TUN 地址", p.tunAddress, text);
        EditText period = field(root, "UDP 路径周期（秒）", p.lifetime, number);
        Runnable showMode = () -> {
            forward.setVisibility(mode.isChecked() ? View.GONE : View.VISIBLE);
            root.setVisibility(mode.isChecked() ? View.VISIBLE : View.GONE);
        };
        mode.setOnCheckedChangeListener((button, checked) -> showMode.run());
        showMode.run();
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle(existing == null ? "添加隧道" : "编辑隧道")
                .setView(scroll).setNegativeButton("取消", null).setPositiveButton("保存", null).create();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String name = title.getText().toString().trim();
            Profile profile = new Profile(endpoint.getText().toString().trim(), secret.getText().toString().trim(),
                    mode.isChecked(), virtual.getText().toString().trim(), tun.getText().toString().trim(),
                    period.getText().toString().trim(), local.getText().toString().trim(), target.getText().toString().trim());
            if (name.isEmpty() || name.length() > 48 || (existing == null && profiles.names().contains(name))) {
                toast("请输入未使用的名称，最多 48 个字符");
                return;
            }
            String error = validate(profile);
            if (error != null) {
                toast(error);
                return;
            }
            try {
                profiles.save(name, profile);
                cancelPing();
                dialog.dismiss();
                render();
            } catch (Exception e) {
                toast("保存失败，请检查 Android 密钥库");
            }
        });
    }

    private static String validate(Profile p) {
        if (!p.endpoint.matches("[a-zA-Z0-9.-]+:[0-9]{1,5}"))
            return "请输入域名或 IPv4 地址及端口";
        String[] endpoint = p.endpoint.split(":");
        String host = endpoint[0];
        boolean local = host.equals("127.0.0.1") || host.equalsIgnoreCase("localhost");
        if (!validPort(endpoint[1]) || !(local || (host.matches("[0-9.]+")
                ? unicast(host) : Patterns.DOMAIN_NAME.matcher(host).matches())))
            return "服务端地址或端口无效";
        if (!p.key.matches("[A-Za-z0-9+/]{43}=") ||
                !Base64.encodeToString(Base64.decode(p.key, 0), Base64.NO_WRAP).equals(p.key))
            return "请填写服务端的 32 字节 Base64 密钥";
        if (p.root) {
            if (!unicast(p.virtualIp) || !unicast(p.tunAddress) || p.virtualIp.equals(p.tunAddress)
                    || host.equals(p.virtualIp))
                return "请填写不同的单播 IPv4 地址，虚拟 IP 不能与端点相同";
            if (!p.lifetime.matches("[1-9][0-9]{0,3}") || Integer.parseInt(p.lifetime) > 3600)
                return "周期范围为 1 到 3600 秒";
        } else {
            if (!validPort(p.localPort) || !validPort(p.targetPort))
                return "端口范围为 1 到 65535";
            if (local && endpoint[1].equals(p.localPort))
                return "本机监听地址不能与服务端端点相同";
        }
        return null;
    }
}
