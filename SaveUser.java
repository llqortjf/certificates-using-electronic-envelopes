import java.io.IOException;
import java.io.ObjectOutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Scanner;
import java.io.BufferedReader;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;

public class SaveUser {
	public static void main(String[] args) {
		Scanner s = new Scanner(System.in);
		//Hash 객체 생성
		Hash hd = new Hash();

		System.out.print("등록할 연구원 아이디: ");
		String id = s.nextLine().trim();
		
		//이미 등록된 아이디인지 확인 (등록된 아이디일 경우 프로그램 종료(다시 실행해서 입력))
		if (isDuplicatedId(id)) {
			System.out.println("이미 등록된 연구원 아이디입니다.");
			System.out.println("다른 아이디를 입력해 주세요.");
			s.close();
			return;
		}
		
		System.out.print("등록할 비밀번호: ");
		char[] password = s.nextLine().trim().toCharArray();

		byte[] passwordBytes = charToBytes(password);
		//메모리에서 데이터 삭제
		Arrays.fill(password, ' ');
		
		//salt 저장할 16바이트 크기 배열 생성
		byte[] saltBytes = new byte[16];
		
		//보안용 랜덤 값 생성하는 객체 생성
		SecureRandom random = new SecureRandom();
		//saltBytes 배열 안에 랜덤 바이트 값 채움
		random.nextBytes(saltBytes);
		
		byte[] totalPassword = new byte[passwordBytes.length + saltBytes.length];
		System.arraycopy(passwordBytes, 0, totalPassword, 0, passwordBytes.length);
		System.arraycopy(saltBytes, 0, totalPassword, passwordBytes.length, saltBytes.length);
		
		//비밀번호 + salt -> 해시값 계산
		byte[] hashData = hd.calcHashVal(totalPassword);
		
		Arrays.fill(passwordBytes, (byte) 0);
		Arrays.fill(totalPassword, (byte) 0);
		
//		
		try (DataOutputStream dos = new DataOutputStream(new FileOutputStream("users.txt", true))) {
	        byte[] idBytes = id.getBytes(StandardCharsets.UTF_8);

	        dos.writeInt(idBytes.length);
	        dos.write(idBytes);

	        dos.writeInt(saltBytes.length);
	        dos.write(saltBytes);

	        dos.writeInt(hashData.length);
	        dos.write(hashData);

	        System.out.println("\n연구원 계정이 저장되었습니다.");
	        System.out.println("저장 파일명: users.txt");
	    } catch (IOException e) {
	        System.out.println("계정 저장 중 오류가 발생했습니다.");
	        e.printStackTrace();
	    }
		
		
		// 연구원의 키 페어 생성
        KeyPairGenerator keyGen = null;
		try {
			keyGen = KeyPairGenerator.getInstance("RSA");
		} catch (NoSuchAlgorithmException e) {
			e.printStackTrace();
		}
        keyGen.initialize(2048); 
        KeyPair keyPair = keyGen.generateKeyPair();
        
        PublicKey publicKey = keyPair.getPublic();
        PrivateKey privateKey = keyPair.getPrivate();
        
        String pubKeyName = id+"Public.key";
        String privateKeyName = id+"Private.key";

        try (FileOutputStream fos = new FileOutputStream(pubKeyName);
          		 ObjectOutputStream oos = new ObjectOutputStream(fos)) {
              oos.writeObject(publicKey);
          }catch (IOException e) {
   			e.printStackTrace();
   		}
          
        try (FileOutputStream fos = new FileOutputStream(privateKeyName);
          		 ObjectOutputStream oos = new ObjectOutputStream(fos)){
              oos.writeObject(privateKey);
          }catch (IOException e) {
   			e.printStackTrace();
   		}

		s.close();
	}

	
	//이미 등록되어 있는 아이디인지 확인
	static boolean isDuplicatedId(String inputId) {
		File file = new File("users.txt");

		if (!file.exists()) {
			return false;
		}

		//user.txt 파일 존재 -> 한 줄씩 읽어서 아이디 비교
		try (BufferedReader br = new BufferedReader(new FileReader(file))) {
			String line;

			while ((line = br.readLine()) != null) {
				String[] data = line.split(",");

				//파일 형식이 정상적으로 3개 데이터 있고, 저장된 아이디 = 새로 입력한 아이디 -> 중복
				if (data.length == 3 && data[0].trim().equals(inputId)) {
					return true;
				}
			}
		} catch (IOException e) {
			System.out.println("회원정보 파일을 확인하는 중 오류가 발생했습니다.");
		}

		return false;
	}
	
	static byte[] charToBytes(char[] chars) {
	    ByteBuffer byteBuffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));

	    byte[] bytes = new byte[byteBuffer.remaining()];
	    byteBuffer.get(bytes);

	    return bytes;
	}

}

