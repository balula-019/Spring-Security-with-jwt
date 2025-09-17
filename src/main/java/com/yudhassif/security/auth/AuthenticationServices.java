package com.yudhassif.security.auth;

import com.yudhassif.security.config.JwtService;
import com.yudhassif.security.token.Token;
import com.yudhassif.security.token.TokenRepository;
import com.yudhassif.security.token.TokenType;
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
    private final TokenRepository tokenRepository;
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

     var savedUser = repository.save(user);
//muddy code
        Map<String, Object> extraClaims = new HashMap<>();
        extraClaims.put("id", user.getId());
        extraClaims.put("authorities", user.getAuthorities());
//end

        var jwtToken = jwtService.generateToken(user);
// i extract method by right click on right handside then to edit
        saveUserToken(savedUser, jwtToken);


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
    private void saveUserToken(User user, String jwtToken) {
        var token = Token.builder()
                .user(user)
                .token(jwtToken)
                .tokenType(TokenType.BEARER)
                .expired(false)
                .revoked(false)
                .build();
        tokenRepository.save(token);
    }
    private void revokeAllUserToken(User user){
        //this check the token that is valid in the database
        // valid token here means token that are not expired and revoked as the @Query annonation written in token repository
        var validUserToken = tokenRepository.findAllValidTokensByUser(user.getId());
        // if the token is expired and revoked do nothing
        if (validUserToken.isEmpty())
            return;
        // for each token which are expired and revoked set to true
        validUserToken.forEach(t -> {
            t.setExpired(true);
            t.setRevoked(true);
        });
        tokenRepository.saveAll(validUserToken);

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
        //after calling method in that database it will show either the token is expired and revoked or not
        revokeAllUserToken(user);
        saveUserToken(user, jwtToken);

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
