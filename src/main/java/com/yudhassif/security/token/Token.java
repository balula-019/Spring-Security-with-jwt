package com.yudhassif.security.token;

import com.yudhassif.security.user.User;
import jakarta.persistence.*;
import lombok.*;

@Data
@AllArgsConstructor
@Builder
@NoArgsConstructor
@Entity
public class Token {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private long id;
    private String token;
    @Enumerated(EnumType.STRING)
    private TokenType tokenType;
    private boolean expired;
    private boolean revoked;
    // it load the user that you want in the database
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "userId")
    @ToString.Exclude
    private User user;
}
