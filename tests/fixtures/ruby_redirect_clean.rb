# Fixture: clean Rails redirect — the scanner must report ZERO findings here.
class SessionsController < ApplicationController
  def create
    redirect_to root_path
    redirect_to "/dashboard"
    redirect_to user_path(current_user)
    # redirect_to params[:return_to] is dangerous — a comment must stay silent
  end
end
