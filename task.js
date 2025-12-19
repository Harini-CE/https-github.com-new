const express=require("express");
const mongoose=require("mongoose");
const jwt=require("jsonwebtoken");
const bcrypt=require("bcrypt");

const url="mongodb://localhost:27017/kongu";

const app=express();
const router=express.Router();
const JWT_SECRET="secretkey";

app.use(express.json());
mongoose.connect(url)
.then(()=>console.log("MongoDB connected"))
.catch((err)=>console.log(err));

const data= new mongoose.Schema({
    Roll_no:{type:String,required:true,unique:true},
    Name:{type:String,required:true},
    password:{type:String,required:true},
    Tamil:{type:Number,required:true},
    English:{type:Number,required:true},
    Maths:{type:Number,required:true},
    Science:{type:Number,required:true},
    Social_Science:{type:Number,required:true},
});

const Person=mongoose.model("PersonFinal",data);

const authMiddleware=(req,res,next)=>{
    const authHeader=req.headers.authorization;
    const token=authHeader.split(" ")[1];
    try{
        req.user=jwt.verify(token,JWT_SECRET);
        next();
    }   catch{
        res.status(401).json({message:"Invalid or expired token"});
    }
};

app.post("/register",async(req,res)=>{
    try{
        const person=new Person(req.body);
        await person.save();
        res.status(201).json(person);
    }catch(err){
        res.status(400).json({message:err.message});
    }
});
app.use("/person",router);

app.post("/login",async(req,res)=>{
    const { Roll_no} = req.body;
    const user=await Person.findOne({Roll_no});
    if(!user){
        return res.status(401).json({message:"User not found"});
    }
    else{
        const token=jwt.sign({Roll_no},JWT_SECRET,{expiresIn: "1h"});
        res.json({token});
    }
});

app.get("/verify",authMiddleware,(req,res)=>{
    res.json({message:"Token is valid"});
});

router.get("/",authMiddleware,async(req,res)=>{
    const person=await Person.find();
    res.json(person);
});

//-----------------------register with hashed password------------------------
app.post("/register1",async(req,res)=>{
    try{
        const{Roll_no, Name, password, Tamil, English, Maths, Science, Social_Science}=req.body;
        const hashedPassword=await bcrypt.hash(password,10);
        const person=new Person({
            Roll_no,
            Name,
            password:hashedPassword,
            Tamil,
            English,
            Maths,
            Science,
            Social_Science
        });
        await person.save();
        res.status(201).json(person);
    }catch(err){
        res.status(400).json({message:err.message});
    }
});


//-----------------------login with hashed password------------------------
app.post("/login1",async(req,res)=>{
    try{
    const { Roll_no, password} = req.body;
    const user=await Person.findOne({Roll_no});
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
    return res.status(401).json({ error: "Invalid password" });
}
    const token=jwt.sign(
        {Roll_no: user.Roll_no},
        JWT_SECRET,
        {expiresIn: "1h"}
    );
    res.json({token});
}catch(err){
    res.status(500).json({error:err.message});
}
});


app.listen(3000, () => {
    console.log("Server running on port 3000");
});

