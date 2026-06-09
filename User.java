
public class User {
	
	 byte[] salt;
	 byte[] hash;

	 User(byte[] salt, byte[] hash) {
		 this.salt = salt;
		 this.hash = hash;
	}
}
