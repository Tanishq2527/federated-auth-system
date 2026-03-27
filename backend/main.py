from fastapi import FastAPI
from routes import auth
from starlette.middleware.sessions import SessionMiddleware



app = FastAPI()

@app.get("/")
def root():
    return {"message": "Federated Authentication System Running"}



app.include_router(auth.router)


app.add_middleware(
    SessionMiddleware,
    secret_key="supersecretkey"
)