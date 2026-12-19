package eu.oonn.kcptcp;
import android.app.*;
import android.content.Intent;
import android.net.VpnService;
import android.os.*;
import android.util.Log;
import hev.htproxy.TProxyService;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
public class KcpVpnService extends VpnService {
    public static volatile boolean running=false;
    public static volatile boolean starting=false;
    public static volatile String status="未运行";
    private ParcelFileDescriptor tun; private java.lang.Process coreProc; private Thread monitor; private volatile boolean stopping=false;
    private String server,psk,sni,iface,localIp,gwMac; private int socksPort=11080; private boolean external=false;
    static void setStatus(String s){ status=s; Log.i("kcptcp",s); }
    public int onStartCommand(Intent it,int flags,int startId){
        if(it!=null && "STOP".equals(it.getAction())){ stopAll(); return START_NOT_STICKY; }
        if(running||starting){ setStatus("已在运行/启动中，忽略重复启动"); return START_STICKY; }
        starting=true;
        server=it.getStringExtra("server"); psk=it.getStringExtra("psk"); sni=it.getStringExtra("sni");
        iface=it.getStringExtra("iface"); localIp=it.getStringExtra("localIp"); gwMac=it.getStringExtra("gwMac");
        socksPort=it.getIntExtra("socksPort",11080); external=it.getBooleanExtra("external",false); stopping=false;
        startFg("启动中");
        new Thread(this::startAll).start();
        return START_STICKY;
    }
    private void startFg(String text){
        // targetSdk 34 前台服务类型：VPN 用 specialUse（清单已声明）
        if(Build.VERSION.SDK_INT>=34) startForeground(1,notification(text),android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        else startForeground(1,notification(text));
    }
    private Notification notification(String text){
        NotificationManager nm=(NotificationManager)getSystemService(NOTIFICATION_SERVICE);
        if(Build.VERSION.SDK_INT>=26) nm.createNotificationChannel(new NotificationChannel("vpn","VPN",NotificationManager.IMPORTANCE_LOW));
        Notification.Builder b=Build.VERSION.SDK_INT>=26?new Notification.Builder(this,"vpn"):new Notification.Builder(this);
        return b.setContentTitle("KCP FakeTCP").setContentText(text).setSmallIcon(android.R.drawable.stat_sys_upload).build();
    }
    private void startAll(){
        try{
            if(external){
                // 外部 core 模式：core 由 Termux/root shell 启动，本服务只建 TUN+hev
                setStatus("外部 core 模式，探活 SOCKS5 127.0.0.1:"+socksPort+"…");
                if(!waitSocks(5)) throw new IOException("外部 core 的 SOCKS5 127.0.0.1:"+socksPort
                    +" 不通。请先在 Termux 里 su 后运行 start-core.sh start，确认 core 起来再点启动。");
                buildTunAndHev();
                running=true; starting=false; setStatus("运行中（外部 core）→ "+server+"（"+ConfigGen.familyLabel(server)+"）");
                startFg("运行中（外部 core）→ "+server);
                monitor=new Thread(this::monitorLoop); monitor.start();
                return;
            }
            setStatus("释放 core…");
            File core=new File(getFilesDir(),"kcp-core");
            try(InputStream in=getAssets().open("kcp-core"); OutputStream out=new FileOutputStream(core)){
                byte[] buf=new byte[65536]; int n; while((n=in.read(buf))>0) out.write(buf,0,n);
            }
            core.setExecutable(true,false);
            File cfg=new File(getFilesDir(),"client.yaml");
            Files.write(cfg.toPath(),ConfigGen.clientYaml(server,psk,sni,iface,localIp,gwMac,socksPort).getBytes(StandardCharsets.UTF_8));
            try{ Files.setPosixFilePermissions(cfg.toPath(),java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")); }catch(Exception ignored){}
            killCore(); // 清残留 core，避免 SOCKS5 端口冲突导致新 core 退出并清掉防火墙规则
            launchCore(core,cfg);
            setStatus("等待 SOCKS5 127.0.0.1:"+socksPort+"…");
            if(!waitSocks(30)) throw new IOException("core SOCKS5 未就绪。core.log 尾部:\n"+logTail());
            buildTunAndHev();
            running=true; starting=false; setStatus("运行中 → "+server+"（"+ConfigGen.familyLabel(server)+"）");
            startFg("运行中 → "+server);
            monitor=new Thread(this::monitorLoop); monitor.start();
        }catch(Exception e){ String m="启动失败: "+e.getMessage(); stopAll(); setStatus(m); }
    }
    private void buildTunAndHev() throws Exception{
        setStatus("建立 TUN…");
        Builder b=new Builder().setSession("KCP FakeTCP").setMtu(1500)
            .addAddress("10.0.0.2",32).addRoute("0.0.0.0",0)
            .addAddress("fd00::2",128).addRoute("::",0)
            .addDnsServer("1.1.1.1").addDnsServer("2606:4700:4700::1111");
        try{ b.addDisallowedApplication(getPackageName()); }catch(Exception ignored){}
        tun=b.establish();
        if(tun==null) throw new IOException("TUN 建立失败（VPN 权限？）");
        File hev=new File(getFilesDir(),"hev.yaml");
        Files.write(hev.toPath(),ConfigGen.hevYaml(socksPort).getBytes(StandardCharsets.UTF_8));
        if(!TProxyService.TProxyStartService(hev.getAbsolutePath(),tun.getFd()))
            throw new IOException("hev-socks5-tunnel 启动失败");
    }
    private void launchCore(File core,File cfg) throws Exception{
        String log=new File(getFilesDir(),"core.log").getAbsolutePath();
        String cmd=core.getAbsolutePath()+" client --auto-firewall -c "+cfg.getAbsolutePath()+" >> "+log+" 2>&1";
        coreProc=Su.exec(cmd);
    }
    private String logTail(){
        try{
            File f=new File(getFilesDir(),"core.log");
            if(!f.exists()) return "(无 core.log，su 可能未授权。"+Su.HINT+")";
            byte[] all=Files.readAllBytes(f.toPath());
            int from=Math.max(0,all.length-1500);
            String t=new String(all,from,all.length-from,StandardCharsets.UTF_8).trim();
            return t.isEmpty()?"(core.log 为空，su 可能未授权。"+Su.HINT+")":t;
        }catch(Exception e){ return "(读 core.log 失败: "+e.getMessage()+")"; }
    }
    private boolean waitSocks(int sec){
        for(int i=0;i<sec*2 && !stopping;i++){
            if(coreProc!=null && !coreProc.isAlive()){
                try{Thread.sleep(300);}catch(Exception ignored){} // 等日志落盘
                return false;
            }
            try(Socket s=new Socket()){ s.connect(new InetSocketAddress("127.0.0.1",socksPort),500); return true; }
            catch(Exception e){ try{Thread.sleep(500);}catch(Exception ignored){} }
        } return false;
    }
    private void monitorLoop(){
        int fails=0; int restarts=0; long backoffMs=10000;
        while(!stopping && running){
            try{Thread.sleep(10000);}catch(Exception e){return;}
            boolean ok; try(Socket s=new Socket()){ s.connect(new InetSocketAddress("127.0.0.1",socksPort),1000); ok=true; }catch(Exception e){ ok=false; }
            if(ok){ if(fails>=3) setStatus("运行中 → "+server+"（"+ConfigGen.familyLabel(server)+"）"); fails=0; restarts=0; backoffMs=10000; continue; }
            if(++fails<3) continue;
            if(external){ setStatus("外部 core SOCKS5 不通，请在 Termux 检查 start-core.sh status"); continue; }
            // 先区分 core 进程死活：进程活着但 SOCKS 不通（TUN 劫持/假死）不盲目 kill，
            // 把状态和日志尾部亮出来；进程已退出才重拉，且退避、限次，避免重启循环掩盖根因。
            boolean alive=coreProc!=null&&coreProc.isAlive();
            if(alive){
                setStatus("core 进程存活但 SOCKS5 127.0.0.1:"+socksPort+" 探活失败（第 "+fails+" 次），未杀 core。core.log 尾部:\n"+logTail());
                if(fails<6) continue; // 给足观察窗口，连续 6 次（约 60 秒）仍不通才重拉
            } else {
                int code=-1; try{ if(coreProc!=null) code=coreProc.exitValue(); }catch(Exception ignored){}
                setStatus("core 进程已退出（退出码="+code+"），准备重拉。core.log 尾部:\n"+logTail());
            }
            if(restarts>=5){ setStatus("core 重拉已达 5 次仍失败，停止自动重拉，请看 core.log 尾部:\n"+logTail()); return; }
            restarts++;
            try{
                Thread.sleep(backoffMs); backoffMs=Math.min(backoffMs*2,120000);
                if(stopping||!running) return;
                killCore();
                launchCore(new File(getFilesDir(),"kcp-core"),new File(getFilesDir(),"client.yaml"));
                if(waitSocks(30)){ setStatus("运行中（已重连）→ "+server+"（"+ConfigGen.familyLabel(server)+"）"); fails=0; }
                else setStatus("core 重拉后 SOCKS5 未就绪（第 "+restarts+" 次）。core.log 尾部:\n"+logTail());
            }catch(Exception e){ setStatus("重连失败: "+e.getMessage()); }
        }
    }
    private void killCore(){
        try{ Su.exec("pkill -f 'kcp-core client'").waitFor(); }catch(Exception ignored){}
        if(coreProc!=null) coreProc.destroy();
    }
    private synchronized void stopAll(){
        stopping=true; running=false; starting=false;
        try{ TProxyService.TProxyStopService(); }catch(Exception ignored){}
        if(!external) killCore(); // 外部模式 core 由 Termux 管，本 App 不调 su 也不杀 core
        if(tun!=null){ try{tun.close();}catch(Exception ignored){} tun=null; }
        setStatus("未运行"); stopForeground(true); stopSelf();
    }
    public void onDestroy(){ if(running) stopAll(); super.onDestroy(); }
    public void onRevoke(){ stopAll(); super.onRevoke(); }
}
