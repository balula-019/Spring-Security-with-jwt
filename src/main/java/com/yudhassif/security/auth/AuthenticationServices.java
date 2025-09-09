package com.yudhassif.security.auth;

import com.yudhassif.security.config.JwtService;
import com.yudhassif.security.user.Role;
import com.yudhassif.security.user.User;
import com.yudhassif.security.user.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.Map;

@Slf4j
@Service
@RequiredArgsConstructor
public class AuthenticationServices {

    private final UserRepository repository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;

    /**
     * Register a new user:
     * - check if email exists
     * - encode password
     * - save to DB
     * - generate JWT token
     */
    public AuthenticationResponse register(RegisterRequest request) {
        var user = User.builder()
                .firstname(request.getFirstname())
                .lastname(request.getLastname())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .role(Role.USER)
                .build();

        repository.save(user);

        Map<String, Object> extraClaims = new HashMap<>();
        extraClaims.put("id", user.getId());
        extraClaims.put("authorities", user.getAuthorities());

        var jwtToken = jwtService.generateToken(extraClaims, user);

        // 🔥 Log it so you see in backend console
        log.info("✅ User registered: {}", user.getEmail());
        log.info("✅ Generated Token: {}", jwtToken);

        // (Optional) Save token to DB (if you want to track it)
        // user.setToken(jwtToken);
        // repository.save(user);

        return AuthenticationResponse.builder()
                .token(jwtToken)
                .message("SignUp Successful")
                .build();
    }

    /**
     * Authenticate existing user:
     * - validate credentials
     * - generate JWT token
     */
    public AuthenticationResponse login(AuthenticationRequest request) {
        try {
            authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            request.getEmail(),
                            request.getPassword()
                    )
            );
        } catch (BadCredentialsException ex) {
            log.warn("❌ Login failed for email: {}", request.getEmail());
            throw new BadCredentialsException("Invalid email or password");
        }

        var user = repository.findByEmail(request.getEmail())
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        var jwtToken = jwtService.generateToken(user);

        // 🔥 Log it so you see in backend console
        log.info("✅ User logged in: {}", user.getEmail());
        log.info("✅ Generated Token: {}", jwtToken);

        // (Optional) Save token to DB
        // user.setToken(jwtToken);
        // repository.save(user);

        return AuthenticationResponse.builder()
                .token(jwtToken)
                .message("Welcome back")
                .build();
    }
}
