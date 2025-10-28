import { Request, Response } from 'express';
import User from '../../models/user.models';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { Role } from '../../models/index';
import Joi from 'joi';
import { sendEmail } from '../../utils/helpers';
import { StatusCode } from '../../config/status';
import { StatusMsg } from '../../config/statusMsg';
import { userType } from '../../config/userType';
import * as userService from '../../services/user.services';
import axios from 'axios';
import prisma from "../../utils/prisma_client";
import { count } from 'console';
import * as organizationService from '../../services/organization.services';
import path from 'path';
import fs from 'fs';

export const adminController = {
  addUserOld: async (req: Request, res: Response) => {
    const ValidationBody = Joi.object({
      name: Joi.string().min(2).max(100).required(),
      email: Joi.string().email().min(4).required(),
      password: Joi.string().min(6).required(),
      mobileNo: Joi.string().min(10).max(15).allow('').optional(),
      countryCode: Joi.string().pattern(/^\+\d{1,4}$/).required(),
      address: Joi.string().min(5).max(200).allow('').optional(),
      latitude: Joi.string().allow('').optional(),
      longitude: Joi.string().allow('').optional(),
      pincode: Joi.string().allow('').optional(),
      countryId: Joi.number().allow('').optional(),
      stateId: Joi.number().allow('').optional(),
      cityId: Joi.number().allow('').optional(),
      userType: Joi.string().valid('ADMIN', 'USER').optional().default('USER')
    });

    try {
      const { value, error } = ValidationBody.validate(req.body);
      if (error) {
        return res.status(400).json({ message: error.details[0].message });
      }

      const creator = (req as any).user;
      if (!creator || creator.userType === value.userType.USER) {
        return res.status(403).json({ message: StatusMsg.UNAUTHORIZED_ACCESS });
      }

      const {
        email, password, name, mobileNo, countryCode,
        cityId, stateId, countryId, address, pincode,
        latitude, longitude,
      } = value;

      // ✅ Check duplicates
      let existingUser = await userService.getUserByEmailOrMobile(email);
      if (existingUser) {
        return res.status(409).json({ message: StatusMsg.USER_EMAIL_PHONE_EXISTS });
      }

      if (mobileNo) {
        existingUser = await userService.getUserByEmailOrMobile(undefined, countryCode, mobileNo);
        if (existingUser) {
          return res.status(409).json({ message: StatusMsg.USER_EMAIL_PHONE_EXISTS });
        }
      }

      // ✅ Validate locations (if provided)
      if (countryId) {
        const country = await prisma.countries.findUnique({ where: { id: countryId } });
        if (!country) return res.status(400).json({ message: "Invalid countryId" });
      }
      if (stateId) {
        const state = await prisma.states.findUnique({ where: { id: stateId } });
        if (!state) return res.status(400).json({ message: "Invalid stateId" });
      }
      if (cityId) {
        const city = await prisma.cities.findUnique({ where: { id: cityId } });
        if (!city) return res.status(400).json({ message: "Invalid cityId" });
      }

      // ✅ Hash password
      const hashedPassword = await bcrypt.hash(password, 10);

      let organizationId: number | null = null;

      // 🧩 Case 1: Master creating an Admin → Create new organization
      if (creator.userType === userType.MASTER) {
        const newOrg = await organizationService.createOrganization({
          name: `${name}'s Organization`,
        });
        organizationId = newOrg.id;
        value.userType = userType.ADMIN; // force admin
      }
      // 🧩 Case 2: Admin creating a User → use admin's org
      else if (creator.userType === userType.ADMIN && value.userType === userType.USER) {
        organizationId = creator.organizationId;
      }
      // 🧩 Case 3: Master creating a User → can assign global org or same as master
      else if (creator.userType === userType.MASTER && value.userType === userType.USER) {
        organizationId = creator.organizationId ?? null;
      }

      const newUser = await userService.createUser2({
        countryCode,
        mobileNo,
        name,
        email: email.toLowerCase(),
        password: hashedPassword,
        countryId,
        stateId,
        cityId,
        address,
        pincode,
        latitude,
        longitude,
        userType: value.userType,
        organizationId
      });

      // ✅ Send welcome email
      await sendEmail({
        to: email,
        subject: 'Welcome to Our Platform',
        html: `Here is your login email: ${email} <br> Password: ${password}`
      });

      return res.status(201).json({
        status: StatusCode.SUCCESS,
        message: StatusMsg.USER_CREATED,
        data: newUser
      });

    } catch (error) {
      console.error("Error in userController.addUser:", error);
      return res.status(500).json({ message: StatusMsg.INTERNAL_SERVER_ERROR, error });
    }
  },
  addUser: async (req: Request, res: Response) => {
    const ValidationBody = Joi.object({
      name: Joi.string().min(2).max(100).required(),
      email: Joi.string().email().min(4).required(),
      password: Joi.string().min(6).required(),
      mobileNo: Joi.string().min(10).max(15).allow('').optional(),
      countryCode: Joi.string().pattern(/^\+\d{1,4}$/).required(),
      address: Joi.string().min(5).max(200).allow('').optional(),
      latitude: Joi.string().allow('').optional(),
      longitude: Joi.string().allow('').optional(),
      pincode: Joi.string().allow('').optional(),
      countryId: Joi.number().allow('').optional(),
      stateId: Joi.number().allow('').optional(),
      cityId: Joi.number().allow('').optional(),
      userType: Joi.string().valid('ADMIN', 'USER').optional().default('USER')
    });

    try {
      const { value, error } = ValidationBody.validate(req.body);
      if (error) return res.status(400).json({ msg: error.details[0].message });

      const creator = (req as any).user;
      if (!creator || creator.userType === value.userType.USER) {
        return res.status(403).json({ msg: StatusMsg.UNAUTHORIZED_ACCESS });
      }

      const {
        email, password, name, mobileNo, countryCode,
        cityId, stateId, countryId, address, pincode,
        latitude, longitude, 
      } = value;

      // ✅ Start a transaction
      const result = await prisma.$transaction(async (tx) => {

        // 🔍 Check duplicate user (email or mobile)
        const existingUser = await tx.user.findFirst({
          where: {
            OR: [
              { email: email.toLowerCase() },
              ...(mobileNo ? [{ mobileNo, countryCode }] : []),
            ],
          },
        });
        if (existingUser) {
          throw new Error(StatusMsg.USER_EMAIL_PHONE_EXISTS);
        }

        // ✅ Validate locations in parallel
        const [country, state, city] = await Promise.all([
          countryId ? tx.countries.findUnique({ where: { id: countryId } }) : null,
          stateId ? tx.states.findUnique({ where: { id: stateId } }) : null,
          cityId ? tx.cities.findUnique({ where: { id: cityId } }) : null,
        ]);
        if (countryId && !country) throw new Error("Invalid countryId");
        if (stateId && !state) throw new Error("Invalid stateId");
        if (cityId && !city) throw new Error("Invalid cityId");

        // ✅ Hash password
        const hashedPassword = await bcrypt.hash(password, 10);

        // ✅ Determine organization logic
        let organizationId: number | null = null;

        if (creator.userType === userType.MASTER) {
          const newOrg = await tx.organization.create({
            data: { name: `${name}'s Organization` },
          });
          organizationId = newOrg.id;
          value.userType = userType.ADMIN; // force admin
        } else if (creator.userType === userType.ADMIN && value.userType === userType.USER) {
          organizationId = creator.organizationId;
        } else if (creator.userType === userType.MASTER && value.userType === userType.USER) {
          organizationId = creator.organizationId ?? null;
        }

        // ✅ Create user
        const newUser = await tx.user.create({
          data: {
            countryCode,
            mobileNo,
            name,
            email: email.toLowerCase(),
            password: hashedPassword,
            countryId,
            stateId,
            cityId,
            address,
            pincode,
            latitude,
            longitude,
            userType: value.userType,
            organizationId,
          },
        });

        return newUser;
      });

      // ✅ Send email outside transaction (non-critical)
      sendEmail({
        to: result.email,
        subject: 'Welcome to Our Platform',
        html: `Here is your login email: ${result.email} <br> Password: ${req.body.password}`,
      }).catch((e) => console.error("Email send failed:", e));

      return res.status(201).json({
        status: StatusCode.SUCCESS,
        msg: StatusMsg.USER_CREATED,
        data: result,
      });
    } catch (error: any) {
      console.error("Error in userController.addUser:", error);
      const msg =
        error.message === StatusMsg.USER_EMAIL_PHONE_EXISTS
          ? StatusMsg.USER_EMAIL_PHONE_EXISTS
          : StatusMsg.INTERNAL_SERVER_ERROR;

      return res.status(500).json({ msg });
    }
  },
