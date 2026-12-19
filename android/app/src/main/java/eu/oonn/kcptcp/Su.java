package eu.oonn.kcptcp;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
/** Magisk su 探测与执行：绝对路径优先，合并 stderr，带超时与可读失败原因。 */
public final class Su {
    public static final String[] CANDIDATES={
        "/sbin/su","/system/bin/su","/system/xbin/su","/debug_ramdisk/su","/data/adb/magisk/su",
        "/data/adb/ksu/bin/su","/data/adb/ap/bin/su","su"
    };
    public static final String HINT="请在 Magisk「超级用户」列表给本 App 授权，且不要把本 App 勾进 DenyList（排除列表），然后重试。";
    private Su(){}
    public static final class Result {
        public final boolean ok; public final int exitCode; public final String output; public final String suPath; public final String message;
        Result(boolean ok,int exitCode,String output,String suPath,String message){
            this.ok=ok; this.exitCode=exitCode; this.output=output==null?"":output.trim();
            this.suPath=suPath; this.message=message;
        }
        public String describe(){
            StringBuilder s=new StringBuilder(message);
            if(suPath!=null) s.append("（su=").append(suPath).append("）");
            if(exitCode!=Integer.MIN_VALUE) s.append(" 退出码=").append(exitCode);
            if(!output.isEmpty()) s.append("\n输出: ").append(output);
            if(!ok) s.append("\n").append(HINT);
            return s.toString();
        }
    }
    /** 依次探测绝对路径（存在即用），全无则退回 PATH 里的 su。 */
    public static String findSu(){ return findSu(CANDIDATES); }
    static String findSu(String[] candidates){
        for(String c:candidates){
            if(c.indexOf('/')<0) return c;
            if(new File(c).exists()) return c;
        }
        return "su";
    }
    static boolean isRootId(String out){ return out!=null && out.contains("uid=0"); }
    static String classify(int exitCode,String out){
        String o=out==null?"":out.toLowerCase();
        if(o.contains("permission denied")||o.contains("not allowed")||o.contains("denied"))
            return "su 被拒绝（Magisk 未授权或本 App 在 DenyList）";
        if(o.contains("no such file")||o.contains("not found"))
            return "找不到 su（Magisk 未安装或 su 被隐藏）";
        return "su 执行失败";
    }
    /** 验 root：触发 Magisk 授权弹窗，timeoutSec 内等用户点允许。仅在 su 根本起不来时换下一个候选路径，避免弹窗刷屏。 */
    public static Result checkRoot(int timeoutSec){
        String lastErr=null;
        for(String cand:CANDIDATES){
            if(cand.indexOf('/')>=0 && !new File(cand).exists()) continue;
            try{
                return run(cand,"id",timeoutSec);
            }catch(IOException e){
                lastErr=cand+": "+e.getMessage(); // 起不来才试下一个
            }
        }
        return new Result(false,Integer.MIN_VALUE,lastErr==null?"":lastErr,null,"找不到可执行的 su");
    }
    static Result run(String suPath,String cmd,int timeoutSec) throws IOException{
        Process p=new ProcessBuilder(suPath,"-c",cmd).redirectErrorStream(true).start();
        final ByteArrayOutputStream buf=new ByteArrayOutputStream();
        Thread reader=new Thread(()->{
            try(InputStream in=p.getInputStream()){
                byte[] b=new byte[4096]; int n;
                while((n=in.read(b))>0) synchronized(buf){ buf.write(b,0,n); }
            }catch(Exception ignored){}
        });
        reader.setDaemon(true); reader.start();
        boolean done;
        try{ done=p.waitFor(timeoutSec,TimeUnit.SECONDS); }
        catch(InterruptedException e){ Thread.currentThread().interrupt(); done=false; }
        if(!done){
            p.destroy();
            return new Result(false,Integer.MIN_VALUE,snapshot(buf),suPath,
                "su 超时（"+timeoutSec+" 秒无响应，Magisk 授权弹窗可能未点允许）");
        }
        try{ reader.join(1000); }catch(Exception ignored){}
        int code=p.exitValue(); String out=snapshot(buf);
        if(code==0 && isRootId(out)) return new Result(true,code,out,suPath,"root 验证通过");
        if(code==0) return new Result(false,code,out,suPath,"su 返回成功但不是 root（uid≠0）");
        return new Result(false,code,out,suPath,classify(code,out));
    }
    private static String snapshot(ByteArrayOutputStream buf){
        synchronized(buf){ return new String(buf.toByteArray(),StandardCharsets.UTF_8); }
    }
    /** 启动长驻命令（core），su 本身起不来时抛 IOException 带路径信息。 */
    public static Process exec(String cmd) throws IOException{
        String su=findSu();
        try{ return new ProcessBuilder(su,"-c",cmd).redirectErrorStream(true).start(); }
        catch(IOException e){ throw new IOException("启动 su 失败（"+su+"）: "+e.getMessage()+"。"+HINT,e); }
    }
}
