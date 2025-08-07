from fastapi import FastAPI, HTTPException, Depends, status
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from passlib.context import CryptContext

from .database import Base, engine, get_db
from . import models 

app = FastAPI()

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class UserAuth(BaseModel):
	email: str
	password: str

def get_password_hash(password: str)-> str:
	return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str)->bool:
	return pwd_context.verify(plain_password, hashed_password)


@app.post("/register", status_code=status.HTTP_201_CREATED)
async def register_user(user_data: UserAuth, db: Session = Depends(get_db)):
	db_user = db.query(models.User).filter(models.User.email == user_data.email).first()
	if db_user:
		raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={"message": "El correo electronico ya esta registrado."})

	hashed_password = get_password_hash(user_data.password)

	new_user = models.User(email=user_data.email, hashed_password=hashed_password)

	db.add(new_user)
	db.commit()
	db.refresh(new_user)

	return {"message": "Usuario registrado exitosamente.", "user_email": new_user.email, "user_id": new_user.id}


@app.post("/login")
async def login_user(user_data: UserAuth, db: Session = Depends(get_db)):
	print(f"Intento de login para: {user_data.email}")

	db_user = db.query(models.User).filter(models.User.email == user_data.email).first()

	if not db_user or not verify_password(user_data.password, db_user.hashed_password):
		print(f"Login fallido para: {user_data.email} - Credenciales incorrectas.")
		raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
			detail={"message": "Credenciales incorrectas. Verifica tu correo y contraseña."})

	print(f"Login exitoso para: {user_data.email}.")
	
	return {"message": "¡Inicio de sesion exitoso!", "user_email": db_user.email}

@app.get("/")
async def read_root():
	return {"message": "¡Bienvenido a tu API de autenticacion!"}
            


