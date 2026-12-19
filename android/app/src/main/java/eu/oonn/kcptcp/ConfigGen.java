package eu.oonn.kcptcp;
public final class ConfigGen {
    public static String esc(String s){ return s==null?"":s.replace("\\","\\\\").replace("\"","\\\"").trim(); }
    public static String clientYaml(String server,String psk,String sni,String iface,String localIp,String gwMac,int socksPort){
        return "mode: client\n"
        +"psk: \""+esc(psk)+"\"\n"
        +"cipher: aes-128-gcm\n"
        +"server_addr: \""+esc(server)+"\"\n"
        +"interface: \""+esc(iface)+"\"\n"
        +"local_ip: \""+esc(localIp)+"\"\n"
        +"gateway_mac: \""+esc(gwMac)+"\"\n"
        +"verify_checksum: true\nkeepalive_interval: 20s\nconn_num: 3\nstripe_conns: 3\n"
        +"tls:\n  enabled: true\n  sni: \""+esc(sni.isEmpty()?"www.microsoft.com":sni)+"\"\n  alpn: [\"h2\", \"http/1.1\"]\n  fingerprint: chrome\n"
        +"kcp:\n  mode: brutal\n  mtu: 1350\n  sndwnd: 4096\n  rcvwnd: 4096\n  data_shards: 10\n  parity_shards: 3\n  auto_fec: true\n  bandwidth_mbps: 250\n  auto_tune: true\n  brutal_max_loss: 0.50\n  brutal_burst_kb: 48\n"
        +"socks5:\n  listen: \"127.0.0.1:"+socksPort+"\"\n";
    }
    public static String hevYaml(int socksPort){
        return "tunnel:\n  mtu: 1500\n  ipv4: 10.0.0.2\n  ipv6: 'fd00::2'\n"
        +"socks5:\n  port: "+socksPort+"\n  address: 127.0.0.1\n  udp: 'udp'\n"
        +"misc:\n  task-stack-size: 81920\n  tcp-read-write-timeout: 300000\n  udp-read-write-timeout: 60000\n  log-file: stderr\n  log-level: warn\n";
    }
    /** 地址族严格跟随 server 字面量：IPv4 字面量=4，[IPv6]=6，非法=0。禁止域名/DNS64 合成地址。 */
    public static int family(String server){
        if(server==null) return 0;
        String v=server.trim();
        if(v.startsWith("[")){
            int e=v.indexOf(']');
            if(e<0) return 0;
            String host=v.substring(1,e);
            return host.contains(":")?6:0;
        }
        int c=v.lastIndexOf(':');
        if(c<=0) return 0;
        String host=v.substring(0,c);
        String[] parts=host.split("\\.",-1);
        if(parts.length!=4) return 0;
        for(String part:parts){
            if(part.isEmpty()||part.length()>3) return 0;
            for(int i=0;i<part.length();i++) if(!Character.isDigit(part.charAt(i))) return 0;
            if(Integer.parseInt(part)>255) return 0;
        }
        return 4;
    }
    public static int port(String server){
        if(server==null) return -1;
        String v=server.trim();
        int c=v.lastIndexOf(':');
        if(c<0||c==v.length()-1) return -1;
        try{ int n=Integer.parseInt(v.substring(c+1)); return (n>0&&n<=65535)?n:-1; }
        catch(Exception e){ return -1; }
    }
    public static String familyLabel(String server){
        int f=family(server);
        return f==4?"IPv4":(f==6?"IPv6":"地址族未知");
    }
    /** 从 core 日志尾部提取 local= 后的本地 IP，供状态区显示实际终点。 */
    public static String parseLocalFromLog(String log){
        if(log==null) return "";
        int i=log.lastIndexOf("local=");
        if(i<0) return "";
        String rest=log.substring(i+6).trim();
        int e=0; while(e<rest.length()&&!Character.isWhitespace(rest.charAt(e))&&rest.charAt(e)!='(') e++;
        return rest.substring(0,e);
    }
    public static String validate(String server,String psk){
        if(server==null||server.trim().isEmpty()) return "服务器地址为空";
        if(family(server)==0) return "服务器须为 IP 字面量：IPv4 如 141.11.140.94:40443，IPv6 须带方括号如 [2a02:...]:40444（不支持域名）";
        if(port(server)<0) return "服务器端口非法";
        if(psk==null||psk.trim().isEmpty()||psk.trim().equals("CHANGE_ME")) return "请填写 PSK";
        return null;
    }
    /** local_ip 手填时地址族必须与 server 一致，防止 v4 终点配 v6 local。 */
    public static String validateLocalIp(String server,String localIp){
        if(localIp==null||localIp.trim().isEmpty()) return null;
        String v=localIp.trim();
        int lf=v.contains(":")?6:4;
        if(lf!=family(server)) return "local_ip 地址族与服务器不一致（服务器 "+familyLabel(server)+"），请清空 local_ip 走自动发现或改填同族地址";
        return null;
    }
}
