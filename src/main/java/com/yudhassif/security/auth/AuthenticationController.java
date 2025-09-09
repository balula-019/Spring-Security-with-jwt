package com.yudhassif.security.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.*;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.validation.FieldError;
import org.springframework.validation.ObjectError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthenticationController {
    private final AuthenticationServices services;
    @PostMapping("/register")
    public ResponseEntity<AuthenticationResponse> register( @Valid @RequestBody RegisterRequest request1){
    return ResponseEntity.ok(services.register(request1));
    }
    @PostMapping("/login")
    public ResponseEntity<AuthenticationResponse> login(@Valid @RequestBody AuthenticationRequest request2){
        return ResponseEntity.ok(services.login(request2));
    }
    //here is the code used to handle validation
    @ExceptionHandler(MethodArgumentNotValidException.class)

    public ResponseEntity<Map<String, String>> handleMethodArgNotValidException(MethodArgumentNotValidException exp, HttpServletRequest request) {
        Map<String, String> errors = new HashMap<>();

        exp.getBindingResult().getAllErrors()
                .forEach(error -> {
                    String fieldName = "object_error"; // Default key for a non-field error
                    if (error instanceof FieldError) {
                        fieldName = ((FieldError) error).getField();
                    } else {
                        // For global object errors, use a generic key
                        fieldName = ((ObjectError) error).getObjectName();
                    }

                    String errorMessage = error.getDefaultMessage();
                    errors.put(fieldName, errorMessage);
                });

        return new ResponseEntity<>(errors, HttpStatus.BAD_REQUEST);
    }

}
