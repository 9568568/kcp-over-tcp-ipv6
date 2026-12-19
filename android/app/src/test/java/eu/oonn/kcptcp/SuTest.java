package eu.oonn.kcptcp;
import java.io.File;
public class SuTest {
    static void check(boolean c,String m){ if(!c) throw new AssertionError(m); }
    public static void main(String[] a) throws Exception{
        check(Su.isRootId("uid=0(root) gid=0(root)"),"uid0");
        check(!Su.isRootId("uid=10123(u0_a123)"),"nonroot");
        check(Su.classify(1,"Permission denied").contains("拒绝"),"denied");
        check(Su.classify(127,"su: not found").contains("找不到"),"notfound");
        check(Su.findSu(new String[]{"/nonexistent/su","su"}).equals("su"),"fallback");
        String sh=new File("/bin/sh").exists()?"/bin/sh":"/system/bin/sh";
        Su.Result ok=Su.run(sh,"echo uid=0",5);
        check(ok.ok && ok.exitCode==0,"run ok: "+ok.describe());
        Su.Result fail=Su.run(sh,"echo Permission denied >&2; exit 1",5);
        check(!fail.ok && fail.exitCode==1 && fail.describe().contains("拒绝"),"run denied: "+fail.describe());
        Su.Result slow=Su.run(sh,"sleep 3",1);
        check(!slow.ok && slow.describe().contains("超时"),"run timeout: "+slow.describe());
        System.out.println("SuTest OK");
    }
}
