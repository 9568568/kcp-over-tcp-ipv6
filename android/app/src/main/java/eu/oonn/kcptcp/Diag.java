package eu.oonn.kcptcp;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.concurrent.TimeUnit;
/** su 诊断：逐候选路径 exists/canExecute/length + exec 原始结果，及环境信息。截图即可定位。 */
public final class Diag {
    private Diag(){}
    static String fileInfo(String path){
        File f=new File(path);
        boolean ex=f.exists();
        return path+" exists="+ex+" canExecute="+(ex&&f.canExecute())
            +" length="+(ex?f.length():-1)+" isFile="+(ex&&f.isFile());
    }
    static String readTrim(String path){
        try{ return new String(Files.readAllBytes(Paths.get(path)),StandardCharsets.UTF_8).trim(); }
        catch(Exception e){ return "(读不到: "+e.getClass().getSimpleName()+": "+e.getMessage()+")"; }
    }
    /** exec 候选 su -c id，短超时；返回原始异常或退出码+输出（截断）。 */
    static String execInfo(String cand,int timeoutSec){
        Process p;
        try{ p=new ProcessBuilder(cand,"-c","id").redirectErrorStream(true).start(); }
        catch(Exception e){ return "exec 异常 "+e.getClass().getName()+": "+e.getMessage(); }
        final ByteArrayOutputStream buf=new ByteArrayOutputStream();
        Thread r=new Thread(()->{
            try(InputStream in=p.getInputStream()){
                byte[] b=new byte[2048]; int n;
                while((n=in.read(b))>0) synchronized(buf){ if(buf.size()<4096) buf.write(b,0,n); }
            }catch(Exception ignored){}
        });
        r.setDaemon(true); r.start();
        boolean done;
        try{ done=p.waitFor(timeoutSec,TimeUnit.SECONDS); }
        catch(InterruptedException e){ Thread.currentThread().interrupt(); done=false; }
        if(!done){ p.destroy(); return "exec 超时 "+timeoutSec+"s（可能在等 Magisk 授权弹窗）输出="+snapshot(buf); }
        try{ r.join(500); }catch(Exception ignored){}
        return "exit="+p.exitValue()+" 输出="+snapshot(buf);
    }
    private static String snapshot(ByteArrayOutputStream buf){
        synchronized(buf){
            String s=new String(buf.toByteArray(),StandardCharsets.UTF_8).trim().replace('\n',' ');
            return s.length()>200?s.substring(0,200)+"…":s;
        }
    }
    static String verdict(boolean rootOk){
        if(rootOk) return "判读: root 可用（任一 su exit=0 且 uid=0），App 内 su 路线可走，直接点启动即可。";
        return "判读: 无任一 su 成功（全部不存在/error=13/被拒）→ su 可能被隐藏（DenyList 强制执行/Shamiko 白名单/Zygisk 隐藏/双开空间），\n"
            +"或 Magisk 授权弹窗未点允许。先点「检测 ROOT」在弹窗里允许；仍失败可勾选「外部 core 模式」，用 Termux root 启动 core。";
    }
    /** envLines 由 Activity 传入（Build 指纹/版本/uid 等 Android 专有信息），保持本类可单测。 */
    public static String collect(String[] envLines){
        StringBuilder s=new StringBuilder();
        s.append("== 环境 ==\n");
        for(String l:envLines) s.append(l).append('\n');
        s.append("PATH=").append(System.getenv("PATH")).append('\n');
        s.append("SELinux enforce=").append(readTrim("/sys/fs/selinux/enforce")).append('\n');
        s.append("== su 候选 ==\n");
        boolean rootOk=false;
        for(String c:Su.CANDIDATES){
            String info;
            if(c.indexOf('/')>=0){
                s.append(fileInfo(c)).append('\n');
                if(!new File(c).exists()) continue;
                info=execInfo(c,5);
            }else{
                s.append(c).append("（PATH 裸命令）\n");
                info=execInfo(c,5);
            }
            s.append("  ").append(info).append('\n');
            if(info.startsWith("exit=0") && info.contains("uid=0")) rootOk=true;
        }
        s.append(verdict(rootOk));
        return s.toString();
    }
}
