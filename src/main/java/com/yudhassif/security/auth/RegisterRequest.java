package com.yudhassif.security.auth;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.*;

@Data
@Builder
@AllArgsConstructor
@NoArgsConstructor
public class RegisterRequest {
    @NotNull(message = "Firstname should not be empty")
    @Size(min = 2, max= 20, message = "First name must be atleast 2 character")
    @Pattern(regexp = "^[A-Za-z]+$", message = "First name must contain only letters")
    private String firstname;
    @NotNull(message = "lastname should not be empty")
    @Size(min = 2,max = 20, message = "Password must be at least 6 characters long")
    @Pattern(regexp = "^[A-Za-z]+$", message = "lastname must contain only letters")
    private String lastname;
    @NotNull(message = "email is required")
    @Email(message = "Invalid email format")
    private String email;
    @NotNull(message = "Password is required")
//    @Pattern(
//            regexp = "^(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z])(?=.*[@#$%^&+=]).{8,}$",
//            message = "Password must contain uppercase, lowercase, number, special character and be at least 8 characters"
//    )
   private String password;


}
