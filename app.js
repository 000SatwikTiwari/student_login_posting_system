```javascript
require("dotenv").config();

const mongoose = require("mongoose");
const express = require("express");
const { Resend } = require("resend");
const crypto = require("crypto");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const app = express();
const cookieParser = require("cookie-parser");

app.use(express.json());
app.use(cookieParser());

// Resend API
const resend = new Resend(process.env.RESEND_API_KEY);

// Temporary pending users
const pendingUsers = new Map();

// User Schema
const userSchema = new mongoose.Schema({
    email: {
        type: String,
        required: true,
        unique: true,
        trim: true,
        lowercase: true,
        match: /^[^\s@]+@[^\s@]+\.[^\s@]+$/
    },

    password: {
        type: String,
        required: true,
        minlength: 6
    },

    verified: {
        type: Boolean,
        default: false
    }
});

const Student = mongoose.model("Student", userSchema);


// Generate 6 digit OTP
function generateOTP() {
    return crypto.randomInt(100000, 1000000).toString();
}


// Send OTP using Resend API
async function sendOTP(email, otp) {

    const { data, error } = await resend.emails.send({
        from: "Student App <onboarding@resend.dev>",
        to: [email],
        subject: "Email Verification OTP",
        text: `Your OTP is ${otp}. It is valid for 5 minutes.`
    });

    if (error) {
        console.log("Resend error:", error);
        throw new Error("OTP sending failed");
    }

    console.log("OTP sent successfully:", data.id);
}


// REGISTER ROUTE
app.post("/register", async (req, res) => {
    try {
        const email = req.body.email;
        const password = req.body.password;

        // Check required fields
        if (!email || !password) {
            return res.status(400).json({
                message: "Email and password required"
            });
        }

        // Check existing verified user
        const existingUser = await Student.findOne({ email });

        if (existingUser) {
            return res.status(409).json({
                message: "Email already registered"
            });
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);

        // Generate OTP
        const otp = generateOTP();

        // Store temporary user data
        pendingUsers.set(otp, {
            email: email,
            passwordHash: hashedPassword,
            expiresAt: Date.now() + 5 * 60 * 1000
        });

        // Send email
        await sendOTP(email, otp);

        res.status(200).json({
            message: "OTP sent successfully"
        });

    }
    catch (e) {
        console.log(e);

        res.status(500).json({
            message: "Registration failed"
        });
    }
});


// VERIFY EMAIL ROUTE
app.post("/verify-email/:OTP", async (req, res) => {
    try {
        const newotp = req.params.OTP;

        // Get pending user
        const userData = pendingUsers.get(newotp);

        if (!userData) {
            return res.status(400).json({
                message: "Wrong OTP"
            });
        }

        // Check expiry
        if (Date.now() > userData.expiresAt) {
            pendingUsers.delete(newotp);

            return res.status(400).json({
                message: "OTP expired"
            });
        }

        // Save verified user
        const newUser = await Student.create({
            email: userData.email,
            password: userData.passwordHash,
            verified: true
        });

        // Delete temporary data
        pendingUsers.delete(newotp);

        res.status(200).json({
            message: "Email verified and user registered successfully"
        });

    }
    catch (e) {
        console.log(e);

        res.status(500).json({
            message: "Server error"
        });
    }
});


// LOGIN ROUTE
app.post("/login", async (req, res) => {
    try {

        const { email, password } = req.body;

        // 1. Check required fields
        if (!email || !password) {
            return res.status(400).json({
                message: "Email and password required"
            });
        }

        // 2. Find user in database
        const user = await Student.findOne({
            email: email.trim().toLowerCase()
        });

        if (!user) {
            return res.status(401).json({
                message: "Invalid email or password"
            });
        }

        // 3. Check email verification
        if (!user.verified) {
            return res.status(403).json({
                message: "Please verify your email first"
            });
        }

        // 4. Compare password with hashed password
        const isMatch = await bcrypt.compare(
            password,
            user.password
        );

        if (!isMatch) {
            return res.status(401).json({
                message: "Invalid email or password"
            });
        }

        // 5. Generate ACCESS TOKEN (15 minutes)
        const accessToken = jwt.sign(
            {
                userId: user._id
            },
            process.env.JWT_SECRET,
            {
                expiresIn: "15m"
            }
        );

        // 6. Generate REFRESH TOKEN (7 days)
        const refreshToken = jwt.sign(
            {
                userId: user._id
            },
            process.env.JWT_REFRESH_SECRET,
            {
                expiresIn: "7d"
            }
        );

        // 7. Store refresh token in HTTP-only cookie
        res.cookie("refreshToken", refreshToken, {
            httpOnly: true,
            secure: process.env.NODE_ENV === "production",
            sameSite: "strict",
            maxAge: 7 * 24 * 60 * 60 * 1000
        });

        // 8. Send access token to frontend
        res.status(200).json({
            message: "Login successful",
            accessToken: accessToken
        });

    }
    catch (e) {

        console.log(e);

        res.status(500).json({
            message: "Login failed"
        });

    }
});


// REFRESH TOKEN ROUTE
app.post("/refresh-token", async (req, res) => {
    try {

        // 1. Get refresh token from cookie
        const refreshToken = req.cookies.refreshToken;

        if (!refreshToken) {
            return res.status(401).json({
                message: "Refresh token missing"
            });
        }

        // 2. Verify refresh token
        const decoded = jwt.verify(
            refreshToken,
            process.env.JWT_REFRESH_SECRET
        );

        // 3. Generate new access token
        const newAccessToken = jwt.sign(
            {
                userId: decoded.userId
            },
            process.env.JWT_SECRET,
            {
                expiresIn: "15m"
            }
        );

        // 4. Send new access token
        res.status(200).json({
            message: "New access token generated",
            accessToken: newAccessToken
        });

    }
    catch (e) {

        console.log(e);

        res.status(401).json({
            message: "Refresh token expired or invalid. Login again."
        });

    }
});


// LOGOUT ROUTE
app.post("/logout", async (req, res) => {

    // Clear refresh token cookie
    res.clearCookie("refreshToken", {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict"
    });

    res.status(200).json({
        message: "Logout successful"
    });
});


// POST SCHEMA
const postSchema = new mongoose.Schema({

    userId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: "Student",
        required: true
    },

    content: {
        type: String,
        required: true
    }

}, { timestamps: true });

const Post = mongoose.model("Post", postSchema);


// AUTH MIDDLEWARE
function authMiddleware(req, res, next) {
    try {

        // 1. Authorization header se token lena
        const authHeader = req.headers.authorization;

        if (!authHeader || !authHeader.startsWith("Bearer ")) {
            return res.status(401).json({
                message: "Please login first"
            });
        }

        // 2. Bearer ke baad wala token extract karna
        const token = authHeader.split(" ")[1];

        // 3. Token verify karna
        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        // 4. User ki information request mein store karna
        req.user = decoded;

        // 5. Next route execute karna
        next();

    }
    catch (err) {
        return res.status(401).json({
            message: "Invalid or expired token"
        });
    }
}


// CREATE POST ROUTE
app.post("/post", authMiddleware, async (req, res) => {

    try {

        // User se post content lena
        const { content } = req.body;

        // Check content
        if (!content || !content.trim()) {
            return res.status(400).json({
                message: "Post content is required"
            });
        }

        // MongoDB mein post create karna
        const newPost = await Post.create({

            userId: req.user.userId,
            content: content

        });

        res.status(201).json({
            message: "Post created successfully",
            post: newPost
        });

    }
    catch (err) {

        res.status(500).json({
            message: err.message
        });

    }

});


// GET MY POSTS
app.get("/myposts", authMiddleware, async (req, res) => {
    try {
        const posts = await Post.find({
            userId: req.user.userId
        });

        res.status(200).json({
            message: "Posts fetched successfully",
            posts: posts
        });
    }
    catch (err) {
        res.status(500).json({
            message: err.message
        });
    }
});


// SERVER START
async function serveron() {
    try {
        await mongoose.connect(process.env.MONGODB_URI);

        console.log("MongoDB connected");

        const PORT = process.env.PORT || 3000;

        app.listen(PORT, () => {
            console.log(`Server running on port ${PORT}`);
        });
    }
    catch (e) {
        console.log("Server startup error:", e);
        process.exit(1);
    }
}

serveron();
```
