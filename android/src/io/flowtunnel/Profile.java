package io.flowtunnel;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

final class Profile {
    final String endpoint, key, virtualIp, tunAddress, lifetime, localPort, targetPort;
    final boolean root;

    Profile(String endpoint, String key, boolean root, String virtualIp, String tunAddress,
            String lifetime, String localPort, String targetPort) {
        this.endpoint = endpoint;
        this.key = key;
        this.root = root;
        this.virtualIp = root ? virtualIp : "10.202.0.1";
        this.tunAddress = root ? tunAddress : "10.202.0.2";
        this.lifetime = root ? lifetime : "60";
        this.localPort = root ? "18080" : localPort;
        this.targetPort = root ? "8080" : targetPort;
    }

    String encode() {
        return String.join("\n", endpoint, key, root ? "root" : "forward", virtualIp, tunAddress,
                lifetime, localPort, targetPort);
    }

    static Profile decode(String text) {
        String[] f = text.split("\n", -1);
        if (f.length != 8 || !("root".equals(f[2]) || "forward".equals(f[2])))
            throw new IllegalArgumentException("Invalid profile");
        return new Profile(f[0], f[1], "root".equals(f[2]), f[3], f[4], f[5], f[6], f[7]);
    }

    void send(OutputStream out) throws IOException {
        String toml = "mode = 'client'\nendpoint = '" + endpoint + "'\nkey = '" + key + "'\n";
        if (root)
            toml += "virtual_ip = '" + virtualIp + "'\ntun_address = '" + tunAddress
                    + "'\nudp_path_lifetime_seconds = " + lifetime + "\n";
        out.write(toml.getBytes(StandardCharsets.UTF_8));
        out.write(0);
        out.flush();
    }
}
