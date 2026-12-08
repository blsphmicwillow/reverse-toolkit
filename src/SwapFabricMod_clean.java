import net.fabricmc.api.ClientModInitializer;

public class SwapFabricMod
implements ClientModInitializer {
    public void onInitializeClient() {
        VaultBoot.boot("fabric");
    }
}
