package eu.oonn.kcptcp;
import java.io.File;
public class DiagTest {
    static void check(boolean c,String m){ if(!c) throw new AssertionError(m); }
    public static void main(String[] a) throws Exception{
        String sh=new File("/bin/sh").exists()?"/bin/sh":"/system/bin/sh";
        check(Diag.fileInfo(sh).contains("exists=true"),"fileInfo exists");
        check(Diag.fileInfo("/nonexistent/su").contains("exists=false"),"fileInfo missing");
        check(Diag.fileInfo("/nonexistent/su").contains("length=-1"),"fileInfo length");
        String ok=Diag.execInfo(sh,5); // sh -c id
        check(ok.startsWith("exit=0")&&ok.contains("uid="),"execInfo ok: "+ok);
        String bad=Diag.execInfo("/nonexistent/su",5);
        check(bad.contains("exec 异常"),"execInfo missing: "+bad);
        check(Diag.readTrim("/nonexistent").contains("读不到"),"readTrim");
        String all=Diag.collect(new String[]{"Android test","App uid 10123"});
        check(all.contains("PATH=")&&all.contains("SELinux enforce="),"collect env");
        check(all.contains("/sbin/su exists=")&&all.contains("判读:"),"collect candidates+verdict");
        check(Diag.verdict(true).contains("root 可用"),"verdict ok");
        check(Diag.verdict(false).contains("外部 core 模式"),"verdict fail");
        System.out.println("DiagTest OK");
    }
}
