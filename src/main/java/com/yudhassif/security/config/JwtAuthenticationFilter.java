package com.yudhassif.security.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {
    private final JwtService jwtService;
    private final UserDetailsService userDetailsService;

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain)
            throws ServletException, IOException {
//bearer - its like mwenye kibali jwt token always start with this word then the exact token follow and remember to put space between
        //filter its like a security gard you must show your identity(token) so as to be allowed to enter
        // return authorization header name after add request
        final String authHeader = request.getHeader("Authorization");
        final String jwt;
        final String userEmail; //we will want to extract the username from jwt token
        //chek JWT token
        if (authHeader == null || !authHeader.startsWith("Bearer ")) { // so here is null and not start with bearer word then solution is to continue to other filter chain up to get security gad that can generate a token
            filterChain.doFilter(request, response);
            return;
        }
        jwt = authHeader.substring(7); // exctract the pure token by doing substring at index 7 from plain java
//now we have pure jwt token the next step is to validate the jwt token
        userEmail = jwtService.extractUsername(jwt);
        //we need to check if user is authenticated or not so here first if is not authenticated we return the method to fetch from the database
        if (userEmail != null && SecurityContextHolder.getContext().getAuthentication() == null) {
            UserDetails userDetails = this.userDetailsService.loadUserByUsername(userEmail);
            // so we need to create object of the type bean in application configure in order to eliminate that error
            //after that we need to check if the jwt token is valid if its valid we need to go to the security
            if (jwtService.isTokenValid(jwt, userDetails)) {
                //if its valid should be allowed and to be known as authenticated user through the object bellow
                UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken
                        (userDetails, // it inlude user authentication object like username , email ,password
                                null,   // hence no need of password because in this project authenticatian is via jwt so for password it wil just be null
                                userDetails.getAuthorities() // return the list of authorities if its user, admin or analyst and others

                        );
                // setdetails here it add extra info like ip address , session and other then extract by using WebAuthenticationDetailsService.build detail(request)
                authToken.setDetails(
                        // here is the implementation of that extrcted i info from setDetails
                        new WebAuthenticationDetailsSource().buildDetails(request)
                );
                // then update the security context holder according to the diagram
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }
        }
        filterChain.doFilter(request, response);
    }

    }

