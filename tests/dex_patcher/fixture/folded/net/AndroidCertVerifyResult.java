package folded.net;

public final class AndroidCertVerifyResult {
    private final int status;

    public AndroidCertVerifyResult(int status) {
        this.status = status;
    }

    public int getStatus() {
        return status;
    }
}
