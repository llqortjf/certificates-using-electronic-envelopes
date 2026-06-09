import java.io.BufferedInputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

public class Hash {
	//평문을 읽어와서 해시로 계산(파일이름으로 파일 읽음-> 해시로 계산-> arraylist에 넣어서 합침)
		byte[] calcHashVal (byte[] data) { 
		 try {
				MessageDigest messageDigest = MessageDigest.getInstance("SHA-256");
				
				messageDigest.update(data);
				return messageDigest.digest();
			}catch (NoSuchAlgorithmException  e) {
				e.printStackTrace();
			}
			return null;
		}
		
		
		//해시값을 파일에 저장
		void saveBytes(String fname, byte[] b) { 
			try (FileOutputStream fstream = new FileOutputStream(fname)){
				fstream.write(b);
			}
			catch(IOException e) {
				e.printStackTrace();
			}
		}
		
		//파일에 저장된 해시 값을 불러와서 읽음
		byte[] realHashVal(String fname) { 
			
			try(FileInputStream fis = new FileInputStream(fname)){
				try(BufferedInputStream ois = new BufferedInputStream(fis)){
					return ois.readAllBytes();
					
				}
				catch (IOException e) {
					e.printStackTrace();
				}
			}
			catch (IOException e) {
				e.printStackTrace();
			}
			return null;	
		}

		
		//해시값이 동일한지 여부 판단
		boolean compareHashVal(byte[] h1, byte[] h2) {
			if(Arrays.equals(h1, h2))
				return true;
			return false;
		}
		
		//계산된 해시 값 콘솔에 출력
		void printBytes(byte[] b) {
			int lineCount = 0;
			for(byte bytes: b) {			
				System.out.print(String.format("%02x", bytes) + "  ");
				lineCount++;
				
				if(lineCount == 20) {
					lineCount = 0;
					System.out.println();
				}
			}
			System.out.println();
		}
		
}
