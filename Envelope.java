import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.KeyGenerator;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

//전자봉투(작성자의 개인키로 서명)
public class Envelope { 
	public static void saveEnvelope(byte[] content, String fileName, PrivateKey privateKey, PrivateKey firmPrivateKey, PublicKey publicKey, PublicKey sndPublicKey) //연구원의 개인키, 연구소의 개인키, 기업의 공개키
			throws NoSuchAlgorithmException, InvalidKeyException, SignatureException, NoSuchPaddingException, IllegalBlockSizeException, BadPaddingException { //파일 내용의 바이트 값, 파일명 을 매개변수로 받음
		
		byte[] publicKeyBytes = sndPublicKey.getEncoded(); 
		
        //연구원의 개인키로 해시 값을 암호화(서명)
		Signature sig1 = Signature.getInstance("SHA256withRSA");
		sig1.initSign(privateKey);
		sig1.update(content); //원본 텍스트의 바이트 값
		byte[] digitalSign = sig1.sign(); //전자서명 완료
		System.out.println("*연구소 공식 발급 확인용 전자서명 생성 완료*");
		
		//' 연구원 publicKey + 연구원 전자서명 + 원문 ' 바이트로 만들기
		byte[] totalSign1 = null;
		
		try (ByteArrayOutputStream bos = new ByteArrayOutputStream();
				DataOutputStream dos = new DataOutputStream(bos)){
			dos.writeInt(publicKeyBytes.length); //연구원 publicKey 의 바이트 길이 
			dos.write(publicKeyBytes); //연구원 publicKey
			dos.write(digitalSign); //연구원 전자서명
			dos.write(content); //원문
			
			totalSign1 = bos.toByteArray();
		} catch(IOException e) {
			e.printStackTrace();
		}
		
		
		//연구소의 개인키로 해시 값을 암호화(서명)
		Signature sig2 = Signature.getInstance("SHA256withRSA");
		sig2.initSign(firmPrivateKey);
		sig2.update(totalSign1); //원본 텍스트의 바이트 값
		byte[] digitalSign2 = sig2.sign(); //전자서명 완료
		System.out.println("*연구소 공식 발급 확인용 전자서명 생성 완료*");
				
		//' 원문+ 전자서명 ' 만들어서 바이트로 만들기
		byte[] totalSign2 = null;
				
		try (ByteArrayOutputStream bos = new ByteArrayOutputStream()){
			bos.write(digitalSign2);
			bos.write(totalSign1);
					
			totalSign2 = bos.toByteArray();
		} catch(IOException e) {
			e.printStackTrace();
		}
		
	    
		//secret key 생성(AES 대칭암호화로 생성) 
		KeyGenerator keyGen = KeyGenerator.getInstance("AES");
	    keyGen.init(256);
	    SecretKey secretKey = keyGen.generateKey();
        
	    //secret key 로 데이터 암호화 (1)
	    Cipher c1 = Cipher.getInstance("AES");	   
	    c1.init(Cipher.ENCRYPT_MODE, secretKey);
	    byte[] encryptedData = c1.doFinal(totalSign2);
	    
	    
	    //secret key 를 수신자(영희)의 공개키로 암호화 => encryptedAES (2)
	    Cipher c2 = Cipher.getInstance("RSA/ECB/OAEPPadding");
	    c2.init(Cipher.ENCRYPT_MODE, publicKey);
	    byte[] encryptedAES = c2.doFinal(secretKey.getEncoded()); 
	    
	    
	    //전자봉투 저장을 위해 (1) , (2) 를 하나로 합침
	    byte[] total = null;
	    try (ByteArrayOutputStream bos = new ByteArrayOutputStream()){
			bos.write(encryptedAES);
			bos.write(encryptedData);
			
			total = bos.toByteArray();
			System.out.println("*품질보증서 암호화 및 전자봉투 생성 완료*");
		} catch(IOException e) {
			e.printStackTrace();
		}
		
		
	    //전자봉투 파일 저장
		try (FileOutputStream fos = new FileOutputStream(fileName)){
            fos.write(total);
            
            System.out.println("\n품질보증서가 저장되었습니다.");
            System.out.println("저장 파일명: "+ fileName +"\n");
            
        } catch (IOException e) {
            System.out.println("전자봉투 저장 중 오류 발생: " + e.getMessage());
        }
		
    }
	
	
	
	
	public static void loadEnvelope(String fileName, PrivateKey privateKey, PublicKey firmPublicKey) throws NoSuchAlgorithmException, NoSuchPaddingException, InvalidKeyException, IllegalBlockSizeException, BadPaddingException, SignatureException  {
		byte[] fileData= new byte[0];
		
		try(FileInputStream fis = new FileInputStream(fileName)){
			fileData = fis.readAllBytes();
		} catch (IOException e) {
			e.printStackTrace();
		}
		byte[] encryptedAES = Arrays.copyOfRange(fileData, 0, 256);
		byte[] encryptedData = Arrays.copyOfRange(fileData, 256, fileData.length);

		//기업의 privateKey 로 secret키 복호화 (RSA)
		Cipher c1 = Cipher.getInstance("RSA/ECB/OAEPPadding");
	    c1.init(Cipher.DECRYPT_MODE, privateKey);
	    byte[] secretKeyBytes = c1.doFinal(encryptedAES);
	    
	    SecretKey secretKey = new SecretKeySpec(secretKeyBytes, "AES");
		
	    //encryptedData 복호화
	    Cipher c2= Cipher.getInstance("AES");
	    c2.init(Cipher.DECRYPT_MODE, secretKey);
	    byte[] totalData = c2.doFinal(encryptedData);
	    
	    
	    // 여기까지 하면 지금 만들어진 파일은 '원문 + 연구원 서명 + 연구소 서명 ' 의 파일 임
	    
	    byte[] digitalSign2 = Arrays.copyOfRange(totalData, 0, 256); //연구소 전자서명
		byte[] totalSign1 = Arrays.copyOfRange(totalData, 256, totalData.length); //원문+연구원 전자서명
		
		// 연구소 서명 검증
		Signature sig1 = Signature.getInstance("SHA256withRSA");
		sig1.initVerify(firmPublicKey);
		sig1.update(totalSign1); 
		boolean isValid = sig1.verify(digitalSign2);
		
		if(isValid) {
			System.out.println("연구소 서명 인증");
		}else {
			System.out.println("연구소 서명 오류");
			System.exit(0);
		}
		
		
		//'원문+ 연구원 publicKey + 연구원 서명' => 연구원 서명 검증		
		byte[] publicKeyBytes = null;
		byte[] digitalSign1 = null;
		byte[] content = null;

		try (ByteArrayInputStream bis = new ByteArrayInputStream(totalSign1);
		     DataInputStream dis = new DataInputStream(bis)) {

		    int publicKeyLength = dis.readInt();

		    publicKeyBytes = new byte[publicKeyLength];
		    dis.readFully(publicKeyBytes);

		    digitalSign1 = new byte[256];
		    dis.readFully(digitalSign1);

		    content = dis.readAllBytes();
		} catch (IOException e) {
			e.printStackTrace();
		}
		
		//연구원 publicKeyBytes -> publicKey
		KeyFactory keyFactory = KeyFactory.getInstance("RSA");
		X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyBytes);
		PublicKey publicKey = null;
		try {
			publicKey = keyFactory.generatePublic(keySpec);
		} catch (InvalidKeySpecException e) {
			e.printStackTrace();
		}
		
		
		// 서명 검증
		Signature sig2 = Signature.getInstance("SHA256withRSA");
		sig2.initVerify(publicKey);
		sig2.update(content); 
		boolean isValid2 = sig2.verify(digitalSign1);
		
		if(isValid2) {
			System.out.println("연구원 서명 인증");
		}else {
			System.out.println("연구원 서명 오류");
			System.exit(0);
		}
		
		String originalText = new String(content, StandardCharsets.UTF_8); 

		// 원문 확인
		System.out.println("\n**품질보증서 결과**");
		System.out.println("-----------------------------");
		System.out.print(originalText);
		System.out.println("-----------------------------");
	}

}
