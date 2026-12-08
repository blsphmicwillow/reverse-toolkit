import net.minecraftforge.fml.common.Mod;

@Mod(value="perfhelper")
public class SwapForgeMod {
    public static final String MOD_ID = "perfhelper";

    public SwapForgeMod() {
        VaultBoot.boot("forge");
    }
}
