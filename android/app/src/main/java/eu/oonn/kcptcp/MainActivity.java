package eu.oonn.kcptcp;
import android.app.Activity;
import android.content.*;
import android.net.VpnService;
import android.os.*;
import android.view.View;
import android.widget.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
public class MainActivity extends Activity {
    private Spinner preset; private EditText server,psk,sni,iface,localIp,gwMac;
    private TextView status,log,diag; private Button toggle; private CheckBox external; private SharedPreferences prefs;
    private final String[][] PRESETS={{"acck IPv4","141.11.140.94:40443"},{"18519 IPv6","[2a02:180:6:1::348c]:40444"},{"自定义",""}};
    protected void onCreate(Bundle b){
        super.onCreate(b); prefs=getSharedPreferences("cfg",MODE_PRIVATE);
        ScrollView sv=new ScrollView(this); LinearLayout ll=new LinearLayout(this);
        ll.setOrientation(LinearLayout.VERTICAL); ll.setPadding(40,40,40,40); sv.addView(ll);
        TextView title=new TextView(this); title.setText("KCP FakeTCP（root 必需）"); title.setTextSize(20); ll.addView(title);
        preset=new Spinner(this);
        String[] names=new String[PRESETS.length]; for(int i=0;i<names.length;i++) names[i]=PRESETS[i][0];
        preset.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,names));
        preset.setSelection(prefs.getInt("preset",0)); ll.addView(label("服务器预设")); ll.addView(preset);
        server=field(ll,"服务器地址:端口",prefs.getString("server",PRESETS[0][1]));
        psk=field(ll,"PSK（与服务端一致）",prefs.getString("psk","")); psk.setInputType(0x81);
        sni=field(ll,"SNI",prefs.getString("sni","www.microsoft.com"));
        iface=field(ll,"interface（留空自动，如 rmnet_data0/wlan0）",prefs.getString("iface",""));
        localIp=field(ll,"local_ip（留空自动，IPv6 建议手填）",prefs.getString("localIp",""));
        gwMac=field(ll,"gateway_mac（留空自动，IPv6 建议手填）",prefs.getString("gwMac",""));
        // Spinner 首次布局会回调 onItemSelected，不能覆盖已保存的服务器地址；
        // 只响应用户真正切换预设。否则重开 App 会把自定义/已保存终点悄悄换掉。
        final int[] presetInit={prefs.getInt("preset",0)};
        final boolean[] presetFirst={true};
        preset.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){
            public void onItemSelected(AdapterView<?> p,View v,int pos,long id){
                if(presetFirst[0]){ presetFirst[0]=false; if(pos==presetInit[0]) return; }
                if(pos<2) server.setText(PRESETS[pos][1]);
            } public void onNothingSelected(AdapterView<?> p){}
        });
        external=new CheckBox(this);
        external.setText("core 由外部 root 启动（本 App 不调 su，Termux 里跑 start-core.sh）");
        external.setChecked(prefs.getBoolean("external",false)); ll.addView(external);
        toggle=new Button(this); toggle.setText("启动"); ll.addView(toggle);
        status=new TextView(this); ll.addView(status);
        Button rootBtn=new Button(this); rootBtn.setText("检测 root"); ll.addView(rootBtn);
        rootBtn.setOnClickListener(v->{
            status.setText("正在验证 root（Magisk 弹窗请点允许）…");
            new Thread(()->{
                Su.Result r=Su.checkRoot(15);
                runOnUiThread(()->status.setText("root: "+r.describe()));
            }).start();
        });
        Button exportBtn=new Button(this); exportBtn.setText("导出 core+配置+start-core.sh（外部模式用）"); ll.addView(exportBtn);
        exportBtn.setOnClickListener(v->exportFiles());
        Button diagBtn=new Button(this); diagBtn.setText("su 诊断"); ll.addView(diagBtn);
        diag=new TextView(this); diag.setTextSize(11); diag.setTextIsSelectable(true);
        diagBtn.setOnClickListener(v->{
            diag.setText("诊断中（逐个 exec 候选 su，Magisk 弹窗请点允许）…");
            new Thread(()->{
                String[] env={
                    "Android "+Build.VERSION.RELEASE+" SDK "+Build.VERSION.SDK_INT,
                    "指纹 "+Build.FINGERPRINT,
                    "品牌/型号 "+Build.BRAND+" "+Build.MODEL,
                    "App uid "+android.os.Process.myUid()+" pid "+android.os.Process.myPid(),
                    "包名 "+getPackageName()};
                String out=Diag.collect(env);
                runOnUiThread(()->diag.setText(out));
            }).start();
        });
        ll.addView(label("诊断结果（截图发回）")); ll.addView(diag);
        log=new TextView(this); log.setTextSize(11); ll.addView(label("core 日志（尾部）")); ll.addView(log);
        toggle.setOnClickListener(v->{ if(KcpVpnService.running) stopVpn(); else startVpn(); });
        setContentView(sv);
        new Handler(Looper.getMainLooper()).postDelayed(this::refresh,500);
    }
    private TextView label(String s){ TextView t=new TextView(this); t.setText(s); t.setPadding(0,24,0,4); return t; }
    private EditText field(LinearLayout ll,String hint,String val){
        ll.addView(label(hint)); EditText e=new EditText(this); e.setText(val); e.setSingleLine(true); ll.addView(e); return e;
    }
    private void save(){
        prefs.edit().putInt("preset",preset.getSelectedItemPosition())
            .putString("server",server.getText().toString().trim())
            .putString("psk",psk.getText().toString().trim())
            .putString("sni",sni.getText().toString().trim())
            .putString("iface",iface.getText().toString().trim())
            .putString("localIp",localIp.getText().toString().trim())
            .putString("gwMac",gwMac.getText().toString().trim())
            .putBoolean("external",external.isChecked()).apply();
    }
    private void startVpn(){
        if(!external.isChecked()){
            String err=ConfigGen.validate(server.getText().toString(),psk.getText().toString());
            if(err==null) err=ConfigGen.validateLocalIp(server.getText().toString(),localIp.getText().toString());
            if(err!=null){ status.setText(err); return; }
        }
        save();
        if(external.isChecked()){
            // 外部 core 模式：不调 su，服务里先探活 SOCKS5 再建 TUN
            status.setText("外部 core 模式，准备 VPN…");
            Intent prep=VpnService.prepare(this);
            if(prep!=null){ startActivityForResult(prep,1); return; }
            launch(); return;
        }
        // 先验 root（触发 Magisk 授权），通过后再走 VPN 权限，避免 VPN 建了 core 起不来
        toggle.setEnabled(false);
        status.setText("正在验证 root（Magisk 弹窗请点允许）…");
        new Thread(()->{
            Su.Result r=Su.checkRoot(15);
            runOnUiThread(()->{
                toggle.setEnabled(true);
                if(!r.ok){ status.setText("启动中止: "+r.describe()); return; }
                status.setText("root 验证通过，准备 VPN…");
                Intent prep=VpnService.prepare(this);
                if(prep!=null){ startActivityForResult(prep,1); return; }
                launch();
            });
        }).start();
    }
    /** 导出 core/client.yaml/start-core.sh 到外部私有目录，供 Termux root shell 使用。 */
    private void exportFiles(){
        String err=ConfigGen.validate(server.getText().toString(),psk.getText().toString());
        if(err!=null){ status.setText("导出中止: "+err); return; }
        save();
        new Thread(()->{
            try{
                File dir=getExternalFilesDir(null);
                if(dir==null) throw new IOException("外部目录不可用");
                try(InputStream in=getAssets().open("kcp-core");
                    OutputStream out=new FileOutputStream(new File(dir,"kcp-core"))){
                    byte[] buf=new byte[65536]; int n; while((n=in.read(buf))>0) out.write(buf,0,n);
                }
                String yaml=ConfigGen.clientYaml(server.getText().toString().trim(),psk.getText().toString().trim(),
                    sni.getText().toString().trim(),iface.getText().toString().trim(),
                    localIp.getText().toString().trim(),gwMac.getText().toString().trim(),11080);
                Files.write(new File(dir,"client.yaml").toPath(),yaml.getBytes(StandardCharsets.UTF_8));
                try(InputStream in=getAssets().open("start-core.sh");
                    OutputStream out=new FileOutputStream(new File(dir,"start-core.sh"))){
                    byte[] buf=new byte[8192]; int n; while((n=in.read(buf))>0) out.write(buf,0,n);
                }
                String path=dir.getAbsolutePath();
                runOnUiThread(()->status.setText("已导出到 "+path+"\nTermux 里: su 后 sh "+path+"/start-core.sh start\n注意 client.yaml 含 PSK 明文，别外发。"));
            }catch(Exception e){
                runOnUiThread(()->status.setText("导出失败: "+e.getMessage()));
            }
        }).start();
    }
    protected void onActivityResult(int req,int res,Intent data){
        if(req==1 && res==RESULT_OK) launch(); else status.setText("VPN 权限被拒");
    }
    private void launch(){
        Intent i=new Intent(this,KcpVpnService.class);
        i.putExtra("server",server.getText().toString().trim());
        i.putExtra("psk",psk.getText().toString().trim());
        i.putExtra("sni",sni.getText().toString().trim());
        i.putExtra("iface",iface.getText().toString().trim());
        i.putExtra("localIp",localIp.getText().toString().trim());
        i.putExtra("gwMac",gwMac.getText().toString().trim());
        i.putExtra("socksPort",11080); i.putExtra("external",external.isChecked());
        if(Build.VERSION.SDK_INT>=26) startForegroundService(i); else startService(i);
    }
    private void stopVpn(){
        Intent i=new Intent(this,KcpVpnService.class); i.setAction("STOP"); startService(i);
    }
    private byte[] readAll(InputStream in) throws Exception{
        ByteArrayOutputStream o=new ByteArrayOutputStream(); byte[] buf=new byte[4096]; int n;
        while((n=in.read(buf))>0) o.write(buf,0,n); return o.toByteArray();
    }
    private String lastSvcStatus="";
    private void refresh(){
        if(!KcpVpnService.status.equals(lastSvcStatus)){
            lastSvcStatus=KcpVpnService.status;
            status.setText("状态: "+lastSvcStatus);
        }
        toggle.setText(KcpVpnService.running?"停止":"启动");
        try{
            File f=new File(getFilesDir(),"core.log");
            if(f.exists()){
                byte[] all=Files.readAllBytes(f.toPath());
                int from=Math.max(0,all.length-3000);
                String tail=new String(all,from,all.length-from,StandardCharsets.UTF_8);
                log.setText(tail);
                if(KcpVpnService.running){
                    String local=ConfigGen.parseLocalFromLog(tail);
                    status.setText("状态: "+lastSvcStatus+"\n终点 "+server.getText().toString().trim()
                        +"（"+ConfigGen.familyLabel(server.getText().toString())+"）"
                        +(local.isEmpty()?"":" local="+local));
                }
            }
        }catch(Exception ignored){}
        new Handler(Looper.getMainLooper()).postDelayed(this::refresh,2000);
    }
}
