import java.io.DataInputStream;
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SignatureException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Scanner;

import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;

public class MainA {

	public static void main(String[] args) 
			throws InvalidKeyException, NoSuchAlgorithmException, SignatureException, ClassNotFoundException, NoSuchPaddingException, IllegalBlockSizeException, BadPaddingException {
		Scanner s = new Scanner(System.in);
		Hash hd = new Hash();
		
		String ID = "";
		boolean loginSuccess = false;
		final int MAX_ATTEMPTS = 3;
		
		// users.txt 파일의 계정 정보를 HashMap에 저장
		HashMap<String, User> users = loadUsers("users.txt");

		if (users.isEmpty()) {
			System.out.println("등록된 연구원 계정 정보가 없습니다.");
			System.out.println("SaveUser.java를 먼저 실행하여 계정을 등록하세요.");
			s.close();
			return;
		}
		
		System.out.println("[로그인]");
		
		for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
			System.out.print("아이디: ");
			ID = s.nextLine().trim();

			System.out.print("비밀번호: ");
			char[] password = s.nextLine().toCharArray();

			//입력한 아이디에 해당하는 salt와 저장 해시값 확인
			User userInfo = users.get(ID);

			if (userInfo != null) {
				byte[] salt = userInfo.salt;
				byte[] savedHash = userInfo.hash;
				
				byte[] passwordBytes = charToBytes(password);
				//메모리에서 데이터 삭제
				Arrays.fill(password, ' ');
				
				byte[] totalPassword = new byte[passwordBytes.length + salt.length];

				System.arraycopy(passwordBytes, 0, totalPassword, 0, passwordBytes.length);
				System.arraycopy(salt, 0, totalPassword, passwordBytes.length, salt.length);

				byte[] inputHash = hd.calcHashVal(totalPassword);
				
				//메모리에서 데이터 삭제
				Arrays.fill(totalPassword, (byte) 0);
				Arrays.fill(passwordBytes, (byte) 0);
				
				boolean validLogin = false;
				if (savedHash != null && inputHash != null) {
					validLogin = hd.compareHashVal(savedHash, inputHash);
				}
				
				if (validLogin) {
					System.out.println("\n연구원 인증 완료 - 품질보증서 발급이 가능합니다.");
					loginSuccess = true;
					break;
				}
			}

			int remainingAttempts = MAX_ATTEMPTS - attempt;

			if (remainingAttempts > 0) {
				System.out.println("\n아이디 또는 비밀번호가 올바르지 않습니다.");
				System.out.println("다시 입력해주세요.\n남은 시도 횟수: " + remainingAttempts + "회\n");
			} else {
				System.out.println("아이디 또는 비밀번호가 올바르지 않습니다.");
			}
		}

		if (!loginSuccess) {
			System.out.println("\n로그인 실패 횟수가 초과되었습니다.");
			System.out.println("보안을 위해 품질보증서 발급 시스템을 종료합니다.");
			s.close();
			return;
		}
		
		System.out.println("\n분석결과를 작성합니다.");
		System.out.println("-----------------------------");
		System.out.print("기업명: ");
		String company = s.nextLine();
		System.out.print("제품명: ");
		String productName = s.nextLine();
		System.out.print("제품번호: ");
		String productNumber = s.nextLine();
		System.out.print("분석일자: ");
		String analysisDate = s.nextLine();
		
		System.out.println("\n성분 분석 결과");
		System.out.print("pH 측정 결과: ");
		String phResult = s.nextLine();
		System.out.print("중금속 검사 결과: ");
		String metalResult = s.nextLine();
		System.out.print("최종 품질 판정: ");
		String finalResult = s.nextLine();
		System.out.println("-----------------------------");
		
		System.out.print("품질 보증서를 발급하시겠습니까?(y/n): ");
		String issueAnswer = s.nextLine().trim().toLowerCase();
		
		String fileName = company+"_"+productName + "_" + analysisDate +".txt";
		
		String fileContent = "";
		
		if(issueAnswer.equals("y")) {
			fileContent += "기업명: " + company + "\n";
			fileContent += "제품명: " + productName + "\n";
			fileContent += "제품번호: " + productNumber + "\n";
			fileContent += "분석일자: " + analysisDate + "\n\n";
			fileContent += "성분 분석 결과\n" + "pH 측정 결과: " + phResult + "\n";
			fileContent += "중금속 검사 결과: " + metalResult + "\n";
			fileContent += "최종 품질 판정: " + finalResult + "\n";
		}else {
			System.out.println("품질 부적합으로 보증서를 발급하지 않습니다.");
			return;
		}
		
		byte[] contentBytes = fileContent.getBytes();
		
		System.out.print("품질보증서를 발급 중 입니다");
        for (int i = 0; i <= 3; i++) {
              try {
                 Thread.sleep(700); 
              } catch (InterruptedException e) {
                 e.printStackTrace();
              }
              System.out.print(".");
        }
        System.out.println("\n");

        String recipientPublicKey = company + "Pub.key"; //회사명Pub.key 로 저장된 *받는사람의 공개키*
        String senderPrivateKey = ID+"Private.key"; //보내는 사람(연구원) 의 개인키 
        String senderPublicKey = ID+"Public.key"; //보내는 사람(연구원) 의 공개키
        
        //키 가져오기
        PrivateKey privateKey = (PrivateKey)fileInput(senderPrivateKey); 
        PrivateKey firmPrivateKey = (PrivateKey)fileInput("private.key"); 
        PublicKey publicKey = (PublicKey)fileInput(recipientPublicKey);
        PublicKey sndPublicKey = (PublicKey)fileInput(senderPublicKey);
        
        //키 파일 없을 때 NullPointerExceptrion 날 수 있어서 널일 때 오류 메세지 추가
        if (privateKey == null || firmPrivateKey == null 
        		|| publicKey == null || sndPublicKey == null) {
        		s.close();
        		throw new NullPointerException("전자봉투 생성에 필요한 키 파일을 확인할 수 없습니다.\n키 파일을 확인한 후 다시 실행해 주세요.");
        }
        
        //전자봉투 생성
        Envelope.saveEnvelope(contentBytes, fileName, privateKey, firmPrivateKey, publicKey, sndPublicKey); //Envelope.java 에서 전자서명+전자봉투 처리 

		System.out.println("기업에게 품질보증서가 안전하게 전송되었습니다.");
		
	}
	
	
	static Object fileInput(String fn) throws ClassNotFoundException {
		try(FileInputStream fis = new FileInputStream(fn);
			ObjectInputStream ois = new ObjectInputStream(fis)){
				return ois.readObject(); 
		}catch(IOException e) {
			System.out.println("키 파일을 불러올 수 없습니다: " + fn);
			e.printStackTrace();
		}
		return null;
	}

	// users.txt에 저장된 연구원 정보를 HashMap으로 불러오는 메소드
	static HashMap<String, User> loadUsers(String fileName) {
		HashMap<String, User> users = new HashMap<>();

	    try (DataInputStream dis = new DataInputStream(new FileInputStream(fileName))) {
	        while (true) {
	            int idLength = dis.readInt();
	            byte[] idBytes = new byte[idLength];
	            dis.readFully(idBytes);

	            int saltLength = dis.readInt();
	            byte[] saltBytes = new byte[saltLength];
	            dis.readFully(saltBytes);

	            int hashLength = dis.readInt();
	            byte[] hashBytes = new byte[hashLength];
	            dis.readFully(hashBytes);

	            String id = new String(idBytes, StandardCharsets.UTF_8);
	            users.put(id, new User(saltBytes, hashBytes));
	        }
	    } catch (EOFException e) {
	        // 파일 끝까지 잘 읽음
	    	} catch (IOException e) {
	        System.out.println("회원정보 파일을 불러올 수 없습니다.");
	    }

		return users;
	}

	static byte[] charToBytes(char[] chars) {
	    ByteBuffer byteBuffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));

	    byte[] bytes = new byte[byteBuffer.remaining()];
	    byteBuffer.get(bytes);

	    return bytes;
	}

}
