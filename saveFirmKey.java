import java.security.*;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;


public class saveFirmKey {

	public static void main(String[] args) throws NoSuchAlgorithmException, IOException {
		// TODO Auto-generated method stub

        // 키 페어 생성
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048); 
        KeyPair keyPair = keyGen.generateKeyPair();
        
        PublicKey publicKey = keyPair.getPublic();
        PrivateKey privateKey = keyPair.getPrivate();
        
//        // 인코딩
//        byte[] publicKeyBytes = publicKey.getEncoded();
//        byte[] privateKeyBytes = privateKey.getEncoded();
//        
//        // Base64 인코딩
//        String publicKeyBase64 = Base64.getEncoder().encodeToString(publicKeyBytes);
//        String privateKeyBase64 = Base64.getEncoder().encodeToString(privateKeyBytes);
//        
// 
        String firmName = "innisfree";
        String pubKeyName = firmName+"Pub.key";
        String privateKeyName = firmName+".key";
//        
        // 키 파일 저장
      
//        try (FileOutputStream fos = new FileOutputStream(pubKeyName);
//        		 ObjectOutputStream oos = new ObjectOutputStream(fos)) {
//            oos.writeObject(publicKey);
//        }catch (IOException e) {
//			e.printStackTrace();
//		}
//        
//        try (FileOutputStream fos = new FileOutputStream(privateKeyName);
//        		 ObjectOutputStream oos = new ObjectOutputStream(fos)){
//            oos.writeObject(privateKey);
//        }catch (IOException e) {
//			e.printStackTrace();
//		}
        try (FileOutputStream fos = new FileOutputStream("404Public.key");
       		 ObjectOutputStream oos = new ObjectOutputStream(fos)) {
           oos.writeObject(publicKey);
       }catch (IOException e) {
			e.printStackTrace();
		}
       
       try (FileOutputStream fos = new FileOutputStream("404Private.key");
       		 ObjectOutputStream oos = new ObjectOutputStream(fos)){
           oos.writeObject(privateKey);
       }catch (IOException e) {
			e.printStackTrace();
		}

    }
	

}