package eu.oonn.kcptcp;
public class ConfigGenTest {
    static void check(boolean c,String m){ if(!c) throw new AssertionError(m); }
    public static void main(String[] a){
        String y=ConfigGen.clientYaml("141.11.140.94:40443","secret","www.microsoft.com","rmnet_data0","","",11080);
        check(y.contains("server_addr: \"141.11.140.94:40443\""),"server");
        check(y.contains("interface: \"rmnet_data0\""),"iface");
        check(y.contains("127.0.0.1:11080"),"socks");
        String y6=ConfigGen.clientYaml("[2a02:180:6:1::348c]:40444","s","","eth0","2a02::1","fe:00:ba:75:46:d8",11081);
        check(y6.contains("gateway_mac: \"fe:00:ba:75:46:d8\""),"gw");
        check(y6.contains("sni: \"www.microsoft.com\""),"default sni");
        check(ConfigGen.hevYaml(11080).contains("port: 11080"),"hev");
        check(ConfigGen.validate("1.2.3.4:1","x")==null,"valid");
        check(ConfigGen.validate("","x")!=null,"empty server");
        check(ConfigGen.validate("1.2.3.4:1","CHANGE_ME")!=null,"placeholder psk");
        check(ConfigGen.esc("a\"b").equals("a\\\"b"),"escape");
        // 地址族严格跟随字面量
        check(ConfigGen.family("141.11.140.94:40443")==4,"family v4");
        check(ConfigGen.family("[2a02:180:6:1::348c]:40444")==6,"family v6");
        check(ConfigGen.family("example.com:40443")==0,"hostname rejected");
        check(ConfigGen.family("2a02:180:6:1::348c:40444")==0,"bare v6 rejected");
        check(ConfigGen.family("999.1.1.1:40443")==0,"bad octet");
        check(ConfigGen.validate("example.com:40443","x")!=null,"validate hostname");
        check(ConfigGen.validate("[2a02:180:6:1::348c]:40444","x")==null,"validate v6");
        check(ConfigGen.validateLocalIp("141.11.140.94:40443","2409:8a34::1")!=null,"v4 server + v6 local rejected");
        check(ConfigGen.validateLocalIp("141.11.140.94:40443","192.168.1.23")==null,"v4 local ok");
        check(ConfigGen.validateLocalIp("[2a02::1]:40444","")==null,"empty local ok");
        check(ConfigGen.parseLocalFromLog("client iface=wlan0 local=192.168.1.23 (aa:bb) gw_mac=x").equals("192.168.1.23"),"parse local");
        check(ConfigGen.parseLocalFromLog("no local here").isEmpty(),"parse local empty");
        System.out.println("ConfigGenTest OK");
    }
}
