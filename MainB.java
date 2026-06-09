import java.io.FileInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SignatureException;
import java.util.List;
import java.util.Scanner;
import java.util.stream.Collectors;

import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;

public class MainB {

	public static void main(String[] args) throws ClassNotFoundException, InvalidKeyException, NoSuchAlgorithmException, NoSuchPaddingException, IllegalBlockSizeException, BadPaddingException, SignatureException {
		Scanner s = new Scanner(System.in);
		
		System.out.println("[ 화장품 품질보증서 확인 시스템 ]");
		System.out.print("기업명: ");
		String company = s.nextLine().trim();
		
		System.out.println("발급된 품질보증서를 조회합니다.\n");

		
		Path directory = Paths.get(".");  // 현재 폴더
        
        try {
             List<Path> fileList= Files.list(directory)
                .filter(path -> path.getFileName().toString().endsWith(".txt"))
                .filter(path -> path.getFileName().toString().startsWith(company+"_"))
            		.collect(Collectors.toList());
             
             if(fileList.isEmpty()) {
            	 	System.out.println("발급된 품질보증서가 없습니다.");
            		return;
             }else {
            	 	System.out.println("발급된 품질 보증서 목록");
            	 	for (Path list: fileList) {
            	 		System.out.println(list);
            	 	}
             }
                
        } catch (IOException e) {
            e.printStackTrace();
        }
        
        System.out.print("\n확인할 품질보증서의 이름을 입력하세요: ");
        String fileName = s.nextLine().trim(); //innisfree_AC11_260612_(ID).txt
        
        //키 가져오기
        String recipientPrivateKey = company + ".key"; //회사명Pub.key 로 저장된 *받는사람의 공개키*
        
        PrivateKey privateKey = (PrivateKey)fileInput(recipientPrivateKey); 
        PublicKey firmPublicKey = (PublicKey)fileInput("public.key");
		
        Envelope.loadEnvelope(fileName, privateKey, firmPublicKey);
        
	}
	

	static Object fileInput(String fn) throws ClassNotFoundException {
		try(FileInputStream fis = new FileInputStream(fn);
			ObjectInputStream ois = new ObjectInputStream(fis)){
				return ois.readObject(); 
		}catch(IOException e) {
			e.printStackTrace();
		}
		return null;
	}

}
